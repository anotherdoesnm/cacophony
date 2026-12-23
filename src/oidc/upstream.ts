// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import type { Context } from "hono";
import { createHash, createPublicKey, randomBytes, timingSafeEqual, verify as nodeVerify, constants } from "node:crypto";
import type { JsonWebKey } from "node:crypto";
import type { CacophonyConfig, UpstreamIdpConfig } from "../config.js";
import type { UserStore } from "../auth/accounts.js";
import { WebSessionStore, SESSION_COOKIE } from "../auth/websessions.js";
import type { EventBus } from "../events/bus.js";
import { parseJwt, MAX_AGE_LEEWAY_S } from "./jwt.js";
import { VERSION } from "../version.js";

/**
 * Upstream external IdP mode (M2, v0.6.0) — the deployment where the home
 * server acts as a CONFIDENTIAL OIDC client toward a third-party OP instead
 * of authenticating actors itself (spec §6.1's "upstream IdP" deployment; the
 * WACF's authorization-code exchange is witnessed by the upstream OP).
 *
 * Flow (Authorization Code + PKCE S256, OIDC Core §3.1.2/§3.1.3):
 *   GET  /login                → 302 to the upstream OP's authorization
 *                                 endpoint (state + nonce + PKCE, single-use,
 *                                 short-lived server-side record; the state is
 *                                 additionally bound to THIS browser via an
 *                                 HttpOnly double-submit cookie — v0.6.1,
 *                                 closes login CSRF). `prompt` / `max_age`
 *                                 from a `/authorize?...` continuation are
 *                                 forwarded to the OP so re-authentication
 *                                 actually happens (v0.6.1).
 *   GET  /callback/upstream     → validate the state binding, exchange the
 *                                 code with client credentials, verify the ID
 *                                 token against the upstream JWKS (iss, aud,
 *                                 exp, iat, nonce, sub), map/provision the local
 *                                 account, establish the browser session and
 *                                 continue to `next`. The session keeps the
 *                                 UPSTREAM auth_time (not the callback's wall
 *                                 clock), and the fresh-auth proof cookie for
 *                                 /authorize is set only when the upstream
 *                                 authentication itself is fresh (v0.6.1 — an
 *                                 OP-side SSO reuse must not mint freshness).
 *   POST /login                → rejected: with an upstream IdP configured the
 *                                 embedded password login is disabled.
 *
 * Account mapping follows the SCIM direction the spec takes for
 * externalId (§6.2.1): the (iss, sub) pair identifies the account; the FID
 * localpart is taken from `preferred_username` (sanitized to §3.1 rules) with
 * a deterministic hash fallback. Auto-provisioning only ever takes FREE
 * usernames — an upstream identity can never take over an existing account.
 */

const PENDING_LOGIN_TTL_S = 600;
const DISCOVERY_TTL_S = 3600;

/** HttpOnly double-submit cookie that binds `state` to the browser that
 * started the login (v0.6.1 — login CSRF fix). Path-scoped to the callback
 * so it is not even sent anywhere else. */
const STATE_COOKIE = "cacophony_xstate";

/** An upstream authentication counts as "fresh" (able to satisfy
 * prompt=login / max_age at /authorize) only if the OP's auth_time is within
 * this window (v0.6.1). Generous enough for OP processing latency + clock
 * skew, far too small for a re-used SSO session to slip through. */
const FRESH_AUTH_WINDOW_S = 120;

/** Asymmetric JOSE algorithms accepted from the upstream OP. */
const ALLOWED_ALGS = new Set([
  "RS256", "RS384", "RS512",
  "PS256", "PS384", "PS512",
  "ES256", "ES384", "ES512",
  "EdDSA",
]);

/** SHA-2 family per RSA/ECDSA alg. */
const HASH_BY_ALG: Record<string, string> = {
  RS256: "sha256", RS384: "sha384", RS512: "sha512",
  PS256: "sha256", PS384: "sha384", PS512: "sha512",
  ES256: "sha256", ES384: "sha384", ES512: "sha512",
};

export type Jwk = Record<string, unknown>;

export interface UpstreamTokenResponse {
  id_token?: unknown;
  access_token?: unknown;
  token_type?: unknown;
}

interface PendingLogin {
  state: string;
  nonce: string;
  codeVerifier: string;
  next: string;
  expiresAt: number;
  /** prompt forwarded from a /authorize?... continuation ("login" etc.). */
  requiredPrompt?: string;
  /** max_age forwarded from a /authorize?... continuation, seconds. */
  requiredMaxAge?: number;
}

export class UpstreamError extends Error {
  /** 400 = bad/replayed token, 500 = operator misconfiguration, 502 = upstream unreachable/misbehaving. */
  constructor(message: string, readonly status: 400 | 500 | 502 = 502) {
    super(message);
    this.name = "UpstreamError";
  }
}

function isLoopbackHost(host: string): boolean {
  const h = host.toLowerCase();
  return h === "localhost" || h.startsWith("127.") || h === "[::1]" || h === "::1";
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function page(title: string, body: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
    `<title>${escapeHtml(title)} — cacophony</title>` +
    `<style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem}` +
    `h1{font-size:1.2rem}code{background:#f2f2f2;padding:.1rem .3rem;word-break:break-all}</style>` +
    `</head><body>${body}</body></html>`;
}

/** FID localpart rules (spec §3.1) — must match accounts.ts USERNAME_PATTERN. */
const LOCALPART_PATTERN = /^[a-z0-9._%+-]{1,64}$/;

/** Deterministic localpart when preferred_username is missing/invalid. */
function fallbackLocalpart(iss: string, sub: string): string {
  return `up-${createHash("sha256").update(`${iss}|${sub}`).digest("hex").slice(0, 12)}`;
}

export class UpstreamIdp {
  private readonly cfg: UpstreamIdpConfig;
  private readonly config: CacophonyConfig;
  private readonly users: UserStore;
  private readonly webSessions: WebSessionStore;
  private readonly events: EventBus;
  private readonly redirectUri: string;

  private readonly pending = new Map<string, PendingLogin>();
  private discovery: { authorizationEndpoint: string; tokenEndpoint: string; jwksUri: string; expiresAt: number } | null = null;
  private jwks: { keys: Jwk[]; expiresAt: number } | null = null;

  constructor(
    config: CacophonyConfig,
    deps: { users: UserStore; webSessions: WebSessionStore; events: EventBus },
  ) {
    this.config = config;
    this.cfg = config.auth.upstream_idp!;
    this.users = deps.users;
    this.webSessions = deps.webSessions;
    this.events = deps.events;
    this.redirectUri = `${config.server.public_base_url}/callback/upstream`;
  }

  /** Callback URI registered at the upstream OP. */
  get callbackUri(): string {
    return this.redirectUri;
  }

  // --- discovery / jwks ------------------------------------------------------

  private async fetchJson(url: string): Promise<unknown> {
    let response: Response;
    try {
      response = await fetch(url, {
        headers: { Accept: "application/json", "User-Agent": `cacophony-upstream/${VERSION}` },
        signal: AbortSignal.timeout(8000),
        redirect: "error",
      });
    } catch (error) {
      throw new UpstreamError(`could not reach the upstream IdP at ${url}: ${(error as Error).message}`);
    }
    if (response.status !== 200) {
      throw new UpstreamError(`${url} answered ${response.status}`);
    }
    return await response.json().catch(() => {
      throw new UpstreamError(`${url} did not return JSON`);
    });
  }

  private async discover(): Promise<{ authorizationEndpoint: string; tokenEndpoint: string; jwksUri: string }> {
    const now = Math.floor(Date.now() / 1000);
    if (this.discovery && this.discovery.expiresAt > now) {
      return {
        authorizationEndpoint: this.discovery.authorizationEndpoint,
        tokenEndpoint: this.discovery.tokenEndpoint,
        jwksUri: this.discovery.jwksUri,
      };
    }
    const issuerUrl = new URL(this.cfg.issuer);
    // https only: loopback issuers (dev/test) are allowed, everything else
    // http requires the explicit allow_plain_http dev knob.
    if (issuerUrl.protocol !== "https:" &&
        !(this.cfg.allow_plain_http || isLoopbackHost(issuerUrl.hostname))) {
      throw new UpstreamError(
        `upstream IdP issuer must use https (got ${this.cfg.issuer}); loopback or allow_plain_http is required for plain http`,
        500,
      );
    }
    const doc = (await this.fetchJson(
      `${this.cfg.issuer.replace(/\/+$/, "")}/.well-known/openid-configuration`,
    )) as Record<string, unknown>;
    if (doc["issuer"] !== this.cfg.issuer) {
      throw new UpstreamError(
        `upstream discovery issuer mismatch: expected ${this.cfg.issuer}, got ${String(doc["issuer"])}`,
      );
    }
    const authorizationEndpoint = String(doc["authorization_endpoint"] ?? "");
    const tokenEndpoint = String(doc["token_endpoint"] ?? "");
    const jwksUri = String(doc["jwks_uri"] ?? "");
    if (!authorizationEndpoint || !tokenEndpoint || !jwksUri) {
      throw new UpstreamError("upstream discovery must provide authorization_endpoint, token_endpoint and jwks_uri");
    }
    this.discovery = { authorizationEndpoint, tokenEndpoint, jwksUri, expiresAt: now + DISCOVERY_TTL_S };
    return { authorizationEndpoint, tokenEndpoint, jwksUri };
  }

  private async getJwks(): Promise<Jwk[]> {
    const now = Math.floor(Date.now() / 1000);
    if (this.jwks && this.jwks.expiresAt > now) return this.jwks.keys;
    const doc = (await this.fetchJson((await this.discover()).jwksUri)) as { keys?: unknown };
    if (!doc || !Array.isArray(doc.keys)) {
      throw new UpstreamError("upstream JWKS must be {keys: [...]}", 500);
    }
    this.jwks = { keys: doc.keys as Jwk[], expiresAt: now + DISCOVERY_TTL_S };
    return this.jwks.keys;
  }

  // --- ID-token signature verification ---------------------------------------

  /** Verify one JWT signature under a JWK; never throws. */
  private verifySignature(parsed: ReturnType<typeof parseJwt>, jwk: Jwk): boolean {
    if (parsed === null) return false;
    const alg = String(parsed.header.alg ?? "");
    if (!ALLOWED_ALGS.has(alg)) return false;
    const kty = String(jwk["kty"] ?? "");
    const expectedKty = alg.startsWith("RS") || alg.startsWith("PS") ? "RSA" : alg.startsWith("ES") ? "EC" : "OKP";
    if (kty !== expectedKty) return false;
    try {
      const key = createPublicKey({ key: jwk as unknown as JsonWebKey, format: "jwk" });
      const data = Buffer.from(parsed.signingInput, "utf8");
      const sig = Buffer.from(parsed.signature);
      if (alg === "EdDSA") return nodeVerify(null, data, key, sig);
      const hash = HASH_BY_ALG[alg]!;
      if (alg.startsWith("PS")) {
        return nodeVerify(
          hash,
          data,
          { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_DIGEST },
          sig,
        );
      }
      return nodeVerify(hash, data, key, sig);
    } catch {
      return false;
    }
  }

  /** Verified ID-token claims; throws UpstreamError on any failure. */
  async verifyIdToken(idToken: unknown, expectedNonce: string): Promise<Record<string, unknown>> {
    if (typeof idToken !== "string" || idToken.length === 0) {
      throw new UpstreamError("upstream token response carries no id_token");
    }
    const parsed = parseJwt(idToken);
    if (!parsed) throw new UpstreamError("upstream id_token is not a well-formed JWT");
    const alg = String(parsed.header.alg ?? "");
    if (!ALLOWED_ALGS.has(alg)) {
      throw new UpstreamError(`upstream id_token alg "${alg}" is not accepted (asymmetric algorithms only)`);
    }
    const jwks = await this.getJwks();
    const kid = parsed.header.kid;
    const candidates = jwks.filter((jwk) => {
      if (String(jwk["use"] ?? "sig") !== "sig") return false;
      if (kid !== undefined && jwk["kid"] !== undefined) return String(jwk["kid"]) === kid;
      return String(jwk["alg"] ?? alg) === alg || jwk["alg"] === undefined;
    });
    if (candidates.length === 0) throw new UpstreamError("no matching key in the upstream JWKS");
    if (!candidates.some((jwk) => this.verifySignature(parsed, jwk))) {
      throw new UpstreamError("upstream id_token signature does not verify");
    }

    const claims = parsed.claims;
    const now = Math.floor(Date.now() / 1000);
    if (claims["iss"] !== this.cfg.issuer) {
      throw new UpstreamError(`unexpected iss "${String(claims["iss"])}"`);
    }
    const aud = claims["aud"];
    const audList = Array.isArray(aud) ? aud.map(String) : [String(aud ?? "")];
    if (!audList.includes(this.cfg.client_id)) {
      throw new UpstreamError(`unexpected aud ${JSON.stringify(aud)}`);
    }
    if (audList.length > 1 && claims["azp"] !== undefined && claims["azp"] !== this.cfg.client_id) {
      throw new UpstreamError("id_token azp does not name this client");
    }
    if (typeof claims["sub"] !== "string" || claims["sub"].length === 0) {
      throw new UpstreamError("id_token sub is missing");
    }
    if (typeof claims["exp"] !== "number" || claims["exp"] <= now) {
      throw new UpstreamError("id_token expired");
    }
    if (typeof claims["iat"] !== "number" || claims["iat"] > now + 300) {
      throw new UpstreamError("id_token iat is in the future");
    }
    if (claims["nonce"] !== expectedNonce) {
      throw new UpstreamError("id_token nonce does not match the login request (replay suspected)", 400);
    }
    return claims;
  }

  // --- token exchange -----------------------------------------------------------

  private async exchangeCode(code: string, codeVerifier: string): Promise<UpstreamTokenResponse> {
    const { tokenEndpoint } = await this.discover();
    const form = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: this.redirectUri,
      client_id: this.cfg.client_id,
      code_verifier: codeVerifier,
    });
    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    };
    if (this.cfg.auth_method === "client_secret_basic" && this.cfg.client_secret !== undefined) {
      // RFC 6749 §2.3.1: percent-encode both components before joining.
      const basic = Buffer.from(
        `${encodeURIComponent(this.cfg.client_id)}:${encodeURIComponent(this.cfg.client_secret)}`,
      ).toString("base64");
      headers["Authorization"] = `Basic ${basic}`;
    } else if (this.cfg.auth_method === "client_secret_post" && this.cfg.client_secret !== undefined) {
      form.set("client_secret", this.cfg.client_secret);
    }
    let response: Response;
    try {
      response = await fetch(tokenEndpoint, {
        method: "POST",
        headers,
        body: form.toString(),
        signal: AbortSignal.timeout(8000),
        redirect: "error",
      });
    } catch (error) {
      throw new UpstreamError(`token endpoint unreachable: ${(error as Error).message}`);
    }
    if (response.status !== 200) {
      throw new UpstreamError(`token endpoint answered ${response.status}`);
    }
    return (await response.json().catch(() => {
      throw new UpstreamError("token endpoint did not return JSON");
    })) as UpstreamTokenResponse;
  }

  // --- login orchestration -------------------------------------------------------

  /** GET /login in upstream mode: redirect the browser to the OP. */
  async redirectToUpstream(c: Context, nextParam: string): Promise<Response> {
    const state = randomBytes(24).toString("base64url");
    const nonce = randomBytes(24).toString("base64url");
    const codeVerifier = randomBytes(48).toString("base64url");
    const codeChallenge = createHash("sha256").update(codeVerifier, "ascii").digest("base64url");
    const now = Math.floor(Date.now() / 1000);
    // v0.6.1: when the login continues an /authorize request, forward its
    // prompt / max_age to the OP so the requested re-authentication actually
    // happens there (they used to be silently dropped).
    let requiredPrompt: string | undefined;
    let requiredMaxAge: number | undefined;
    if (nextParam.startsWith("/authorize?")) {
      const continuation = new URLSearchParams(nextParam.slice("/authorize?".length));
      const prompt = continuation.get("prompt") ?? undefined;
      if (prompt !== undefined && ["login", "consent", "none", "select_account"].includes(prompt)) {
        requiredPrompt = prompt;
      }
      const maxAge = continuation.get("max_age") ?? "";
      if (/^\d+$/.test(maxAge)) requiredMaxAge = Number(maxAge);
    }
    this.pending.set(state, {
      state,
      nonce,
      codeVerifier,
      next: nextParam,
      expiresAt: now + PENDING_LOGIN_TTL_S,
      ...(requiredPrompt !== undefined ? { requiredPrompt } : {}),
      ...(requiredMaxAge !== undefined ? { requiredMaxAge } : {}),
    });
    // Piggyback cleanup on every new login.
    for (const [key, entry] of this.pending) {
      if (entry.expiresAt <= now) this.pending.delete(key);
    }
    const { authorizationEndpoint } = await this.discover();
    const url = new URL(authorizationEndpoint);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", this.cfg.client_id);
    url.searchParams.set("redirect_uri", this.redirectUri);
    url.searchParams.set("scope", this.cfg.scopes);
    url.searchParams.set("state", state);
    url.searchParams.set("nonce", nonce);
    url.searchParams.set("code_challenge", codeChallenge);
    url.searchParams.set("code_challenge_method", "S256");
    if (requiredPrompt !== undefined) url.searchParams.set("prompt", requiredPrompt);
    if (requiredMaxAge !== undefined) url.searchParams.set("max_age", String(requiredMaxAge));
    this.events.publish({ kind: "auth.upstream.redirect", fid: "" });
    // v0.6.1 (login CSRF): bind state to THIS browser. The callback only
    // accepts a state whose value the same browser carries in this HttpOnly
    // cookie — an attacker who completes the OP leg themselves and hands the
    // callback URL to a victim gets rejected.
    setCookie(c, STATE_COOKIE, state, {
      maxAge: PENDING_LOGIN_TTL_S,
      secure: this.useSecureCookies(),
      path: "/callback/upstream",
    });
    return c.redirect(url.toString());
  }

  private useSecureCookies(): boolean {
    return this.config.auth.secure_cookies === true
      ? true
      : this.config.auth.secure_cookies === false
        ? false
        : this.config.oidc.issuer.startsWith("https://");
  }

  /** GET /callback/upstream: complete the code exchange and log the actor in. */
  async handleCallback(c: Context): Promise<Response> {
    const badRequest = (message: string): Response =>
      c.html(page("Login failed", `<h1>Login failed</h1><p class="error">${escapeHtml(message)}</p>`), 400);

    const code = c.req.query("code");
    const state = c.req.query("state");
    if (c.req.query("error")) {
      return badRequest(`The upstream IdP reported: ${c.req.query("error")}`);
    }
    if (!code || !state) {
      return badRequest("Missing code/state from the upstream IdP.");
    }
    // v0.6.1 (login CSRF): the state must come back from the SAME browser that
    // started the login. Double-submit against the HttpOnly cookie set on
    // redirect; consume the cookie on every outcome either way.
    const cookieState = extractCookie(c.req.header("Cookie") ?? "", STATE_COOKIE);
    setCookie(c, STATE_COOKIE, "", { maxAge: 0, secure: this.useSecureCookies(), path: "/callback/upstream" });
    if (!cookieState || !statesEqual(cookieState, state)) {
      return badRequest("The login state is not bound to this browser — start again at /login.");
    }
    const login = this.pending.get(state);
    this.pending.delete(state); // single use regardless of outcome
    if (!login || login.expiresAt <= Math.floor(Date.now() / 1000)) {
      return badRequest("Unknown or expired login state — start again at /login.");
    }

    const tokens = await this.exchangeCode(code, login.codeVerifier);
    const claims = await this.verifyIdToken(tokens.id_token, login.nonce);

    // auth_time from the upstream ID token (else iat) — max_age checks at
    // /authorize judge freshness from the upstream authentication, never
    // from this callback's wall clock (v0.6.1).
    const now = Math.floor(Date.now() / 1000);
    const authTime = typeof claims["auth_time"] === "number"
      ? claims["auth_time"]
      : typeof claims["iat"] === "number"
        ? claims["iat"]
        : now;
    const freshUpstreamAuth = now - authTime <= FRESH_AUTH_WINDOW_S;

    // v0.6.1: if this login was started to satisfy prompt=login / max_age,
    // the OP must actually have (re-)authenticated freshly. An OP-side SSO
    // reuse used to sail through and mint a fresh-looking local auth_time.
    // v0.6.2: the max_age comparison grants MAX_AGE_LEEWAY_S — the OP's
    // auth_time is a second-granular reading from a different host, so an
    // authentication completed one second in the past must still satisfy
    // max_age=0 (crossing a second boundary between the OP's token and
    // this callback must not 400 a fresh login).
    if (login.requiredPrompt === "login" && !freshUpstreamAuth) {
      return badRequest(
        "The upstream IdP did not re-authenticate this user (prompt=login was requested) — the login was not completed. Start again at /login.",
      );
    }
    if (login.requiredMaxAge !== undefined && now - authTime > login.requiredMaxAge + MAX_AGE_LEEWAY_S) {
      return badRequest(
        `The upstream authentication is older than the requested max_age=${login.requiredMaxAge} — the login was not completed. Start again at /login.`,
      );
    }

    // --- account mapping: (iss, sub) first, then provisioning ---------------
    const iss = this.cfg.issuer;
    const sub = String(claims["sub"]);
    let user = this.users.findByUpstream(iss, sub);
    if (!user) {
      const preferred = typeof claims["preferred_username"] === "string" ? claims["preferred_username"] : "";
      const candidate = preferred.toLowerCase();
      const fallback = fallbackLocalpart(iss, sub);
      // v0.6.1: prefer the preferred_username localpart, fall back to the
      // deterministic up-<hash> one when it is taken or invalid — a clash used
      // to 403 the very first login of the identity with no recourse.
      // v0.6.2: gate auto-provision on the occupancy of the localpart ACTUALLY
      // CHOSEN (preferred or fallback). The v0.6.1 gate tested the fallback
      // even when a FREE preferred_username had been selected — an unrelated
      // third-party account squatting the up-<hash> name 403ed a login whose
      // chosen localpart was perfectly usable.
      let localpart = LOCALPART_PATTERN.test(candidate) ? candidate : "";
      const preferredTaken = localpart !== "" && this.users.findByUsername(localpart) !== undefined;
      if (localpart === "" || preferredTaken) localpart = fallback;
      const chosenTaken = this.users.findByUsername(localpart) !== undefined;
      if (this.cfg.provision === "auto" && !chosenTaken) {
        user = this.users.createUpstreamUser(localpart, iss, sub, {
          displayName: typeof claims["name"] === "string" ? claims["name"] : undefined,
        });
        this.events.publish({ kind: "auth.upstream.provisioned", fid: `${localpart}@${this.config.server.domain}` });
      } else {
        // Show (iss, sub) so the operator can bind the account with the
        // `account bind-upstream` CLI — provision="existing" has no other
        // way to create the binding.
        const reason = chosenTaken
          ? preferredTaken
            ? `; the username <code>${escapeHtml(candidate)}</code> is already taken and the deterministic fallback <code>${escapeHtml(fallback)}</code> is also taken`
            : ` and the deterministic fallback <code>${escapeHtml(fallback)}</code> is taken`
          : "";
        return c.html(
          page(
            "No matching account",
            `<h1>No matching account</h1>` +
              `<p>No local account is bound to this upstream identity${reason}.</p>` +
              `<p>Upstream identity: <code>iss=${escapeHtml(iss)}</code> <code>sub=${escapeHtml(sub)}</code></p>` +
              `<p>An operator can bind it: <code>npm start -- account bind-upstream &lt;username&gt; &lt;iss&gt; &lt;sub&gt;</code>.</p>`,
          ),
          403,
        );
      }
    }

    // --- browser session: same rules as the embedded password login ----------
    const fid = this.users.fid(user, this.config.server.domain);
    const sid = extractCookie(c.req.header("Cookie") ?? "", SESSION_COOKIE);
    const existingSession = sid !== undefined ? this.webSessions.get(sid) : null;
    const secure = this.useSecureCookies();
    if (existingSession !== null && existingSession.userId === user.id) {
      // v0.6.1: record the UPSTREAM auth_time — SSO reuse at the OP does not
      // refresh it, so the local session must not claim newer authentication
      // than the OP actually performed (it may be older than the current
      // local value: that is correct, freshness tracks the OP).
      this.webSessions.touchAuthTime(sid!, authTime);
    } else {
      if (sid !== undefined) this.webSessions.destroy(sid);
      const created = this.webSessions.create(user.id, fid, { authTime });
      setCookie(c, SESSION_COOKIE, created.sid, {
        maxAge: this.config.auth.web_session_ttl_s,
        secure,
      });
    }
    // Proof for GET /authorize that an interactive login just completed
    // (satisfies prompt=login once; consumed there). v0.6.1: only set when the
    // upstream authentication itself is fresh — an OP SSO reuse with an
    // hour-old auth_time must not satisfy a prompt=login / max_age check.
    if (freshUpstreamAuth) {
      setCookie(c, "cacophony_xauth_ok", "1", { maxAge: 60, secure });
    }
    this.events.publish({ kind: "auth.login.succeeded", fid });
    return c.redirect(login.next);
  }
}

/** Extract one cookie value from a Cookie header. */
function extractCookie(header: string, name: string): string | undefined {
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    if (part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return undefined;
}

/** Timing-safe state comparison (both sides are same-length base64url). */
function statesEqual(cookieState: string, queryState: string): boolean {
  const a = Buffer.from(cookieState);
  const b = Buffer.from(queryState);
  return a.length === b.length && a.length > 0 && timingSafeEqual(a, b);
}

function setCookie(
  c: Context,
  name: string,
  value: string,
  attrs: { maxAge?: number; httpOnly?: boolean; secure: boolean; path?: string },
): void {
  const parts = [`${name}=${value}`, `Path=${attrs.path ?? "/"}`, "SameSite=Lax"];
  if (attrs.httpOnly !== false) parts.push("HttpOnly");
  if (attrs.secure) parts.push("Secure");
  if (attrs.maxAge !== undefined) parts.push(`Max-Age=${attrs.maxAge}`);
  c.header("Set-Cookie", parts.join("; "), { append: true });
}
