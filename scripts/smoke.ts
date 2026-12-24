// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

/**
 * End-to-end smoke + beta.16 conformance test: boots four servers on free
 * ports with fresh temp data dirs, then exercises the whole v0.6.0 slice:
 *
 *   MAIN INSTANCE, domain cacophony.test (real OIDC, dev login OFF,
 *   device-grant sweeper timer at 1 s):
 *   well-known (§5.2) -> openid-configuration + jwks (embedded IdP) ->
 *   authorize PKCE S256 -> login (scrypt accounts, CSRF, rate limit) ->
 *   consent -> one-time code -> /token exchange (PKCE, code single-use,
 *   burn-on-bad-verifier, TTL) -> HSAT (pending session, §6.4.1) ->
 *   initial ID-Cert issuance -> sensitive-action 401 gate (§6.6) ->
 *   sensitive proofs (happy path, replay, foreign-session nonce, tampered
 *   signature, expired nonce, stale auth_time) -> same-key renewal (§9.1) ->
 *   key trial challenge strings (§4.6) -> RawR (§12.6) -> logout, revocation.
 *   v0.7.0: identity migration redirects (§12.2.1) — a local key-trial
 *   completion for the redirect source, dual source/target confirmation
 *   (foreign target via FSAT, local target via HSAT, both orders), 307s on
 *   GET /idcert/actor/{source} toward the target, withdrawals, §4.6
 *   transparency of local completions.
 *   v0.11.0: §9.2 early revocation (DELETE /idcert/{serial}, Cacophony-defined
 *   route) — current-session cert revoked without the sensitive flow (sign-out
 *   analog) while other certs demand the §6.6 proof; the linked session dies
 *   synchronously; a revoked cert records no key trials and passes neither the
 *   export nor the redirect gate; invalidatedAt + cacheSignature (§9.6) served
 *   and verified; revocations survive a restart.
 *   v0.6.0: pre-seeded users.json is IMPORTED into the SQLite metadata db on
 *   first boot; the periodic device-grant sweeper drops expired grants
 *   without any further traffic.
 *
 *   HOME-A INSTANCE (domain homea.test, CACOPHONY_DEV_LOGIN=1): the actor's
 *   home server for the M2 federation slice — mints an actor ID-Cert on
 *   homea.test which the MAIN instance then fetches + verifies over outbound
 *   s2s to complete a key trial (§6.8): FSAT minted, foreign session usable
 *   (sessions list, RawR allowlist read, revocation), unreachable/evil
 *   foreign servers rejected (502/403), transparency registry (§4.6).
 *
 *   STUB SERVER: impersonates a foreign home server whose server ID-Cert DCs
 *   do not match its domain — must be rejected (§5.2 rule 5). Also used for
 *   the v0.6.0 loopback-gate regression: without s2s.allow_loopback, a FID
 *   with a literal loopback domain must never even reach the server.
 *
 *   UPSTREAM OP STUB + UPSTREAM INSTANCE (domain upstream.test, v0.6.0):
 *   a tiny RS256 OIDC provider (discovery/jwks/authorize/token) plus a
 *   cacophony instance configured as its confidential client — full
 *   browser redirect login, ID-token verification, auto-provisioning.
 *
 * Run: npm run smoke
 */

import "reflect-metadata";
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:net";
import { createServer as createHttpServer, request as httpRequest, type Server as HttpServer } from "node:http";
import { mkdtempSync, rmSync, writeFileSync, readFileSync, statSync, existsSync, mkdirSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as x509 from "@peculiar/x509";
import { X509Certificate, createPublicKey, createHash, randomBytes, verify as verifySignature, generateKeyPairSync, createSign, scryptSync, createCipheriv } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { gzipSync, gunzipSync } from "node:zlib";
import { buildTar, parseTar, buildExportArchive, parseImportArchive } from "../src/migration/p2export.js";
import { hashPassword } from "../src/auth/accounts.js";
import { WebSessionStore } from "../src/auth/websessions.js";
import { DeviceGrantStore } from "../src/routes/device.js";
import { Store } from "../src/storage/db.js";
import { FederationClient, S2sError } from "../src/s2s/federation.js";
import { RawrStore } from "../src/rawr/store.js";
import { EventBus } from "../src/events/bus.js";
import { readEncryptedJson, readPassphrase, decryptJson, loadOrCreateSecret, KeyVaultError, writeEncryptedJson } from "../src/keyvault.js";

const OID_UID = "0.9.2342.19200300.100.1.1";
const OID_CN = "2.5.4.3";
const OID_DC = "0.9.2342.19200300.100.1.25";
const OID_SESSION = "0.9.2342.19200300.100.1.44";

const CLIENT_ID = "cacophony-web";
const REDIRECT_URI = "http://127.0.0.1/cb";

/** Smoke config values (written to the main instance's cacophony.toml). */
const SMOKE_MAX_AUTH_AGE = 6;
const SMOKE_CHALLENGE_TTL = 2;
const SMOKE_CODE_TTL = 1;
const SMOKE_RATE_LIMIT = 3;
const SMOKE_DEVICE_TTL = 8;
const SMOKE_DEVICE_INTERVAL = 1;
/** Key-trial challenge TTL (§4.6 expires) — short so expiry is testable. */
const SMOKE_KEYTRIAL_TTL = 3;
/** Domain of the actor's HOME server instance in the s2s tests. */
const HOME_A = "homea.test";

const HELENA = { username: "helena", password: "helena-pass-9" };
const MALTE = { username: "malte", password: "malte-pass-7" };
const WANDERER = { username: "wanderer", password: "wanderer-pass-9" };

let passed = 0;
let failed = 0;

function check(name: string, condition: boolean, detail = ""): void {
  if (condition) {
    passed += 1;
    console.log(`  PASS ${name}`);
  } else {
    failed += 1;
    console.log(`  FAIL ${name}${detail ? ` — ${detail}` : ""}`);
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolvePromise) => setTimeout(resolvePromise, ms));
}

/**
 * Kill a spawned server AND its whole process group: `npx tsx src/index.ts`
 * spawns grandchild node processes that a plain child.kill() leaves behind.
 * Leaked servers from repeated smoke runs starve the box (observed: OOM
 * aborts in later runs). The children are spawned detached, so each is its
 * own process group and negative-PID kill takes the entire tree down.
 */
function killTree(child: ReturnType<typeof spawn>): void {
  try {
    if (child.pid) process.kill(-child.pid, "SIGKILL");
  } catch {
    try {
      child.kill("SIGKILL");
    } catch {
      // already gone
    }
  }
}

async function freePort(): Promise<number> {
  return new Promise((resolvePromise, rejectPromise) => {
    const probe = createServer();
    probe.listen(0, "127.0.0.1", () => {
      const { port } = probe.address() as { port: number };
      probe.close(() => resolvePromise(port));
    });
    probe.on("error", rejectPromise);
  });
}

async function waitForServer(child: ReturnType<typeof spawn>): Promise<number> {
  return new Promise((resolvePromise, rejectPromise) => {
    const timeout = setTimeout(() => rejectPromise(new Error("server did not start in 30s")), 30000);
    child.stdout!.on("data", (chunk: Buffer) => {
      const text = chunk.toString();
      process.stdout.write(`    [server] ${text}`);
      const match = /CACOPHONY_READY port=(\d+)/.exec(text);
      if (match) {
        clearTimeout(timeout);
        resolvePromise(Number(match[1]));
      }
    });
    child.stderr!.on("data", (chunk: Buffer) => process.stdout.write(`    [server:err] ${chunk}`));
    child.on("exit", (code) => rejectPromise(new Error(`server exited early (code ${code})`)));
  });
}

async function generateCsr(
  fid: string,
  sessionId: string,
  keys?: CryptoKeyPair,
): Promise<{ csrPem: string; keys: CryptoKeyPair }> {
  const keyPair =
    keys ??
    (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]))!;
  const localpart = fid.slice(0, fid.indexOf("@"));
  const domainLabels = fid.slice(fid.indexOf("@") + 1).split(":")[0]!.split(".");
  const csr = await x509.Pkcs10CertificateRequestGenerator.create({
    keys: keyPair,
    name: new x509.Name([
      ...domainLabels.map((label) => ({ [OID_DC]: [{ ia5String: label }] })),
      { [OID_UID]: [fid] },
      { [OID_CN]: [localpart] },
      { [OID_SESSION]: [sessionId] },
    ]),
    signingAlgorithm: { name: "Ed25519" },
  });
  return { csrPem: csr.toString("pem"), keys: keyPair };
}

/** beta.15 §6.1.4 / §9.6: cacheSignature input = "{decimalSerial} {nvb} {nva}[ {invalidatedAt}]". */
function cacheSigInput(
  certPem: string,
  cacheNotValidBefore: string,
  cacheNotValidAfter: string,
  invalidatedAt?: string,
): string {
  const cert = new X509Certificate(certPem);
  const serialDecimal = BigInt(`0x${cert.serialNumber}`).toString(10);
  return (
    `${serialDecimal} ${cacheNotValidBefore} ${cacheNotValidAfter}` +
    (invalidatedAt !== undefined ? ` ${invalidatedAt}` : "")
  );
}

// --- tiny browser plumbing (cookie jar, forms, PKCE) -------------------------

class CookieJar {
  private jar = new Map<string, string>();

  capture(res: Response): void {
    const setter = res.headers.getSetCookie?.() ?? [];
    for (const raw of setter) {
      const pair = raw.split(";")[0] ?? "";
      const eq = pair.indexOf("=");
      if (eq <= 0) continue;
      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();
      if (value === "") this.jar.delete(name);
      else this.jar.set(name, value);
    }
  }

  get(name: string): string | undefined {
    return this.jar.get(name);
  }

  has(name: string): boolean {
    return this.jar.has(name);
  }

  header(): string {
    return Array.from(this.jar.entries()).map(([k, v]) => `${k}=${v}`).join("; ");
  }
}

async function jarFetch(jar: CookieJar, url: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers ?? {});
  if (jar.header()) headers.set("Cookie", jar.header());
  const res = await fetch(url, { ...init, headers, redirect: "manual" });
  jar.capture(res);
  return res;
}

/** Value of a hidden form field, HTML-unescaped. */
function hiddenValue(html: string, name: string): string {
  const m = new RegExp(`<input type="hidden" name="${name}" value="([^"]*)">`).exec(html);
  return (m?.[1] ?? "")
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">");
}

function pkcePair(): { verifier: string; challenge: string } {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier, "ascii").digest("base64url");
  return { verifier, challenge };
}

function decodeJwt(token: string): { header: Record<string, unknown>; claims: Record<string, unknown> } {
  const parts = token.split(".");
  return {
    header: JSON.parse(Buffer.from(parts[0]!, "base64url").toString("utf8")),
    claims: JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")),
  };
}

async function verifyJwtAgainstJwk(token: string, jwkX: string): Promise<boolean> {
  const parts = token.split(".");
  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: "OKP", crv: "Ed25519", x: jwkX },
    { name: "Ed25519" },
    false,
    ["verify"],
  );
  return crypto.subtle.verify(
    "Ed25519",
    key,
    Buffer.from(parts[2]!, "base64url"),
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
  );
}

interface FlowResult {
  authorizeStatus: number;
  sawConsent: boolean;
  reLogin: boolean;
  code: string;
  state: string | null;
  error: string | null;
  verifier: string;
  tokenStatus: number;
  tokenJson: Record<string, any>;
  idToken: string;
}

interface FlowOptions {
  jar: CookieJar;
  scope?: string;
  state?: string;
  nonce?: string;
  prompt?: string;
  maxAge?: string;
  username?: string;
  password?: string;
  stopAtCode?: boolean;
  clientHint?: string;
  /** The v0.9.0 import block logs into the home-a instance, whose default
   * redirect allowlist differs from the main smoke config. */
  redirectUri?: string;
}

/** Drive the full browser authorization code flow against the embedded OP. */
async function runFlow(base: string, opts: FlowOptions): Promise<FlowResult> {
  const jar = opts.jar;
  const { verifier, challenge } = pkcePair();
  const redirectUri = opts.redirectUri ?? REDIRECT_URI;
  const params = new URLSearchParams({
    response_type: "code",
    client_id: CLIENT_ID,
    redirect_uri: redirectUri,
    scope: opts.scope ?? "openid profile",
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  if (opts.state !== undefined) params.set("state", opts.state);
  if (opts.nonce !== undefined) params.set("nonce", opts.nonce);
  if (opts.prompt !== undefined) params.set("prompt", opts.prompt);
  if (opts.maxAge !== undefined) params.set("max_age", opts.maxAge);

  let res = await jarFetch(jar, `${base}/authorize?${params.toString()}`);
  let sawConsent = false;
  let reLogin = false;

  if (res.status === 302 && (res.headers.get("location") ?? "").startsWith("/login")) {
    reLogin = true;
    const loginHtml = await (await jarFetch(jar, `${base}${res.headers.get("location")!}`)).text();
    const csrf = hiddenValue(loginHtml, "csrf");
    const next = hiddenValue(loginHtml, "next");
    const loginRes = await jarFetch(jar, `${base}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: opts.username ?? HELENA.username,
        password: opts.password ?? HELENA.password,
        csrf,
        next,
      }).toString(),
    });
    if (loginRes.status !== 302) {
      throw new Error(`login POST failed with ${loginRes.status}`);
    }
    res = await jarFetch(jar, `${base}${loginRes.headers.get("location")!}`);
  }

  let code = "";
  let returnedState: string | null = null;
  let callbackError: string | null = null;

  if (res.status === 200) {
    sawConsent = true;
    const html = await res.text();
    const consent = await jarFetch(jar, `${base}/authorize/consent`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        response_type: "code",
        client_id: hiddenValue(html, "client_id"),
        redirect_uri: hiddenValue(html, "redirect_uri"),
        scope: hiddenValue(html, "scope"),
        ...(hiddenValue(html, "state") ? { state: hiddenValue(html, "state") } : {}),
        ...(hiddenValue(html, "nonce") ? { nonce: hiddenValue(html, "nonce") } : {}),
        code_challenge: hiddenValue(html, "code_challenge"),
        code_challenge_method: hiddenValue(html, "code_challenge_method"),
        ...(hiddenValue(html, "prompt") ? { prompt: hiddenValue(html, "prompt") } : {}),
        ...(hiddenValue(html, "max_age") ? { max_age: hiddenValue(html, "max_age") } : {}),
        csrf: hiddenValue(html, "csrf"),
        decision: "approve",
      }).toString(),
    });
    const loc = consent.headers.get("location") ?? "";
    const parsed = new URL(loc).searchParams;
    code = parsed.get("code") ?? "";
    returnedState = parsed.get("state");
    callbackError = parsed.get("error");
  } else if (res.status === 302) {
    const loc = res.headers.get("location") ?? "";
    if (!loc.startsWith(redirectUri)) {
      throw new Error(`authorize redirected to unexpected location: ${loc}`);
    }
    const parsed = new URL(loc).searchParams;
    code = parsed.get("code") ?? "";
    returnedState = parsed.get("state");
    callbackError = parsed.get("error");
  } else {
    throw new Error(`unexpected authorize status ${res.status}`);
  }

  if (opts.stopAtCode) {
    return {
      authorizeStatus: res.status,
      sawConsent,
      reLogin,
      code,
      state: returnedState,
      error: callbackError,
      verifier,
      tokenStatus: 0,
      tokenJson: {},
      idToken: "",
    };
  }

  const tokenRes = await fetch(`${base}/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      client_id: CLIENT_ID,
      redirect_uri: redirectUri,
      code_verifier: verifier,
      ...(opts.clientHint !== undefined ? { client_hint: opts.clientHint } : {}),
    }).toString(),
  });
  const tokenJson = (await tokenRes.json().catch(() => ({}))) as Record<string, any>;
  return {
    authorizeStatus: res.status,
    sawConsent,
    reLogin,
    code,
    state: returnedState,
    error: callbackError,
    verifier,
    tokenStatus: tokenRes.status,
    tokenJson,
    idToken: typeof tokenJson["id_token"] === "string" ? tokenJson["id_token"] : "",
  };
}

/** Exchange a specific code/verifier pair against /token. */
async function postToken(
  base: string,
  fields: Record<string, string>,
): Promise<{ status: number; json: Record<string, any> }> {
  const res = await fetch(`${base}/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(fields).toString(),
  });
  return { status: res.status, json: (await res.json().catch(() => ({}))) as Record<string, any> };
}

async function main(): Promise<void> {
  let stubServer: HttpServer | null = null;
  let opServer: HttpServer | null = null;
  const dataDir = mkdtempSync(join(tmpdir(), "cacophony-smoke-"));
  const dataDir2 = mkdtempSync(join(tmpdir(), "cacophony-smoke2-"));
  const dataDir3 = mkdtempSync(join(tmpdir(), "cacophony-smoke3-"));
  // v0.10.0: every spawned instance (main, home-a, upstream, restarts) inherits
  // the key passphrase from THIS process env — encrypted key material at rest.
  const SMOKE_KEY_PASSPHRASE = "smoke-key-passphrase-v10";
  process.env["CACOPHONY_KEY_PASSPHRASE"] = SMOKE_KEY_PASSPHRASE;
  console.log(`\ncacophony smoke test v0.10.1 (data: ${dataDir}, home-a: ${dataDir2}, upstream: ${dataDir3})\n`);

  // Ports first: the main instance's [s2s.host_overrides] must point at the
  // home-a instance and the stub server, so their ports need to be known
  // before the config file is written. opPort is the upstream OP stub.
  const [port, port2, stubPort, port3, opPort] = await Promise.all([
    freePort(),
    freePort(),
    freePort(),
    freePort(),
    freePort(),
  ]);

  // Pre-seed accounts (the v0.6.0 JSON->SQLite migration test: this users.json
  // is imported into cacophony.db on first boot and renamed to .imported).
  const now = Math.floor(Date.now() / 1000);
  writeFileSync(
    join(dataDir, "users.json"),
    JSON.stringify({
      version: 1,
      users: [
        { id: "u-smoke-helena", username: "helena", password: await hashPassword(HELENA.password), createdAt: now, grants: {} },
        { id: "u-smoke-malte", username: "malte", password: await hashPassword(MALTE.password), createdAt: now, grants: {} },
        { id: "u-smoke-wanderer", username: "wanderer", password: await hashPassword(WANDERER.password), createdAt: now, grants: {} },
      ],
    }),
  );

  // Short TTLs so expiry paths are testable in seconds.
  const smokeToml = join(dataDir, "smoke.toml");
  writeFileSync(
    smokeToml,
    [
      `[server]`,
      `domain = "cacophony.test"`,
      ``,
      `[auth]`,
      `login_rate_limit_max = ${SMOKE_RATE_LIMIT}`,
      `challenge_ttl_s = ${SMOKE_CHALLENGE_TTL}`,
      `max_auth_age_s = ${SMOKE_MAX_AUTH_AGE}`,
      `keytrial_ttl_s = ${SMOKE_KEYTRIAL_TTL}`,
      `device_user_code_ttl_s = ${SMOKE_DEVICE_TTL}`,
      `device_poll_interval_s = ${SMOKE_DEVICE_INTERVAL}`,
      ``,
      `[oidc]`,
      `code_ttl_s = ${SMOKE_CODE_TTL}`,
      `redirect_uris = ["${REDIRECT_URI}", "http://localhost/cb"]`,
      ``,
      `# Dev/test federation plumbing (spec §5.2/§6.8): the home-a instance`,
      `# federates without DNS; unreachable.test is a dead port; evil.test is`,
      `# the impersonating stub server started later in this run.`,
      `[s2s.host_overrides]`,
      `"${HOME_A}" = "http://127.0.0.1:${port2}"`,
      `"unreachable.test" = "http://127.0.0.1:1"`,
      `"evil.test" = "http://127.0.0.1:${stubPort}"`,
      ``,
    ].join("\n"),
  );

  const child = spawn("npx", ["tsx", "src/index.ts"], {
    cwd: join(import.meta.dirname, ".."),
    detached: true,
    env: {
      ...process.env,
      CACOPHONY_CONFIG: smokeToml,
      CACOPHONY_DATA: dataDir,
      CACOPHONY_PORT: String(port),
      // v0.6.0: 1 s periodic device-grant sweeper + 2 s retention grace (see the
      // sweeper test at the end — expired pending grants disappear with NO
      // further traffic, but a poll racing just past expiry still gets
      // expired_token inside the grace window).
      CACOPHONY_DEVICE_SWEEP_INTERVAL_S: "1",
      CACOPHONY_DEVICE_GRACE_S: "2",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout!.setEncoding("utf8");
  child.stderr!.setEncoding("utf8");

  const child2Env = { ...process.env };
  delete child2Env["CACOPHONY_CONFIG"];
  const child2 = spawn("npx", ["tsx", "src/index.ts"], {
    cwd: join(import.meta.dirname, ".."),
    detached: true,
    env: {
      ...child2Env,
      CACOPHONY_DATA: dataDir2,
      CACOPHONY_PORT: String(port2),
      CACOPHONY_DOMAIN: HOME_A,
      CACOPHONY_DEV_LOGIN: "1",
      CACOPHONY_ADMIN_USERNAME: "bootstrapadmin",
      CACOPHONY_ADMIN_PASSWORD: "bootstrap-pass-123",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child2.stdout!.setEncoding("utf8");
  child2.stderr!.setEncoding("utf8");

  // v0.6.0 upstream external IdP mode: instance 3 runs as a confidential
  // client toward the stub OP started later in this run.
  const OP_BASE = `http://127.0.0.1:${opPort}`;
  const UPSTREAM_CLIENT_ID = "cacophony-confidential";
  const UPSTREAM_CLIENT_SECRET = "upstream-s3cret-9";
  const child3Env = { ...child2Env };
  const child3 = spawn("npx", ["tsx", "src/index.ts"], {
    cwd: join(import.meta.dirname, ".."),
    detached: true,
    env: {
      ...child3Env,
      CACOPHONY_DATA: dataDir3,
      CACOPHONY_PORT: String(port3),
      CACOPHONY_DOMAIN: "upstream.test",
      CACOPHONY_UPSTREAM_IDP_ISSUER: OP_BASE,
      CACOPHONY_UPSTREAM_IDP_CLIENT_ID: UPSTREAM_CLIENT_ID,
      CACOPHONY_UPSTREAM_IDP_CLIENT_SECRET: UPSTREAM_CLIENT_SECRET,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child3.stdout!.setEncoding("utf8");
  child3.stderr!.setEncoding("utf8");
  // v0.7.1: the main instance is RESTARTED mid-run (persistence regression
  // block below) — the replacement process is tracked here for cleanup.
  let childRestarted: ReturnType<typeof spawn> | null = null;

  try {
    const [mainPort, devPort, upstreamPort] = await Promise.all([
      waitForServer(child),
      waitForServer(child2),
      waitForServer(child3),
    ]);
    if (mainPort !== port || devPort !== port2 || upstreamPort !== port3) {
      throw new Error(
        `port mismatch: main ${mainPort} != ${port} or dev ${devPort} != ${port2} or upstream ${upstreamPort} != ${port3}`,
      );
    }
    const base = `http://127.0.0.1:${port}`;
    const core = `${base}/.p2/core/v1`;
    const devBase = `http://127.0.0.1:${port2}`;
    const upstreamBase = `http://127.0.0.1:${port3}`;

    // --- v0.6.0: JSON -> SQLite migration (M2) ---------------------------------
    // The pre-seeded users.json must have been imported on first boot, the db
    // must carry both accounts and the file renamed out of the way.
    check(
      "legacy users.json imported + renamed to users.json.imported (M2 migration)",
      existsSync(join(dataDir, "users.json.imported")) && !existsSync(join(dataDir, "users.json")),
      "imported marker missing",
    );
    const dbPath = join(dataDir, "cacophony.db");
    const smokeDb = new DatabaseSync(dbPath, { readOnly: true });
    const migratedUsers = smokeDb.prepare("SELECT username FROM users ORDER BY username").all() as Array<{ username: string }>;
    check(
      "imported accounts are queryable in cacophony.db",
      migratedUsers.map((u) => u.username).join(",") === "helena,malte,wanderer",
      JSON.stringify(migratedUsers),
    );
    smokeDb.close();

    // --- discovery (spec §5.2) + embedded IdP metadata ------------------------
    const wk = await fetch(`${base}/.well-known/polyproto-core`);
    const wkJson = (await wk.json()) as { api?: string; oidc_discovery?: string };
    check(
      "well-known 200 with api + oidc_discovery (spec §5.2 field name)",
      wk.status === 200 &&
        (wkJson.api ?? "").endsWith("/.p2/core/") &&
        typeof wkJson.oidc_discovery === "string" &&
        wkJson.oidc_discovery.length > 0,
      JSON.stringify(wkJson),
    );
    check(
      "well-known oidc_discovery points at the embedded OP discovery document",
      wkJson.oidc_discovery === `${base}/.well-known/openid-configuration`,
      wkJson.oidc_discovery,
    );

    const contact = await fetch(`${core}/contact`);
    const contactJson = (await contact.json()) as { mail?: string };
    check("contact 200 with mail", contact.status === 200 && typeof contactJson.mail === "string");

    const caps = await fetch(`${core}/capabilities`);
    const capsJson = (await caps.json()) as Array<{
      extension?: { id?: string; version?: string };
      capabilities?: string[];
    }>;
    const coreCaps = capsJson.find((entry) => entry.extension?.id === "core");
    check(
      "capabilities 200 with core entry, semver extension version",
      caps.status === 200 &&
        Boolean(coreCaps) &&
        /^\d+\.\d+\.\d+$/.test(coreCaps!.extension!.version ?? ""),
      JSON.stringify(capsJson),
    );

    // --- embedded OIDC provider metadata (M1) ------------------------------------
    const opcfg = await fetch(`${base}/.well-known/openid-configuration`);
    const opcfgJson = (await opcfg.json()) as Record<string, any>;
    check(
      "openid-configuration: issuer, endpoints, S256, EdDSA, public clients",
      opcfg.status === 200 &&
        opcfgJson["issuer"] === base &&
        opcfgJson["authorization_endpoint"] === `${base}/authorize` &&
        opcfgJson["token_endpoint"] === `${base}/token` &&
        opcfgJson["userinfo_endpoint"] === `${base}/userinfo` &&
        opcfgJson["jwks_uri"] === `${base}/.well-known/jwks.json` &&
        JSON.stringify(opcfgJson["code_challenge_methods_supported"]) === JSON.stringify(["S256"]) &&
        JSON.stringify(opcfgJson["id_token_signing_alg_values_supported"]) === JSON.stringify(["EdDSA"]) &&
        JSON.stringify(opcfgJson["token_endpoint_auth_methods_supported"]) === JSON.stringify(["none"]) &&
        JSON.stringify(opcfgJson["grant_types_supported"]) === JSON.stringify(["authorization_code"]),
      JSON.stringify(opcfgJson),
    );

    const jwks = await fetch(`${base}/.well-known/jwks.json`);
    const jwksJson = (await jwks.json()) as { keys?: Array<Record<string, any>> };
    const jwk = jwksJson.keys?.[0] ?? {};
    const jwkX = String(jwk["x"] ?? "");
    check(
      "jwks: single OKP/Ed25519 key with kid + base64url x",
      jwks.status === 200 &&
        jwksJson.keys?.length === 1 &&
        jwk["kty"] === "OKP" &&
        jwk["crv"] === "Ed25519" &&
        jwk["alg"] === "EdDSA" &&
        typeof jwk["kid"] === "string" &&
        jwk["kid"].length > 0 &&
        /^[A-Za-z0-9_-]{43}$/.test(jwkX),
      JSON.stringify(jwksJson),
    );

    const devLoginOff = await fetch(`${base}/.p2/dev/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fid: "helena@cacophony.test" }),
    });
    check("dev login is OFF by default -> 404 (not mounted)", devLoginOff.status === 404);

    // --- server ID-Cert with verifiable cacheSignature (spec §9.6) -------------
    const serverCertResp = await fetch(`${core}/idcert/server`);
    const serverCertJson = (await serverCertResp.json()) as {
      idCertPem?: string;
      cacheNotValidBefore?: string;
      cacheNotValidAfter?: string;
      cacheSignature?: string;
    };
    const serverCert = new X509Certificate(serverCertJson.idCertPem!);
    const cacheInput = cacheSigInput(
      serverCertJson.idCertPem!,
      serverCertJson.cacheNotValidBefore!,
      serverCertJson.cacheNotValidAfter!,
    );
    const cacheOk = verifySignature(
      null,
      Buffer.from(cacheInput),
      serverCert.publicKey,
      Buffer.from(serverCertJson.cacheSignature ?? "", "hex"),
    );
    check(
      "server ID-Cert: PEM + string timestamps + 128-hex cacheSignature over spec concat",
      serverCertResp.status === 200 &&
        typeof serverCertJson.cacheNotValidBefore === "string" &&
        /^[0-9a-f]{128}$/.test(serverCertJson.cacheSignature ?? "") &&
        cacheOk,
      `input="${cacheInput}"`,
    );
    check("server ID-Cert: self-signature verifies", serverCert.verify(serverCert.publicKey));
    const serverCertParsed = new x509.X509Certificate(serverCertJson.idCertPem!);
    const serverBc = serverCertParsed.extensions.find(
      (e) => e.type === "2.5.29.19",
    ) as x509.BasicConstraintsExtension;
    const serverKu = serverCertParsed.extensions.find(
      (e) => e.type === "2.5.29.15",
    ) as x509.KeyUsagesExtension;
    check(
      "server ID-Cert: CA=true, pathlen=0, keyCertSign critical (spec §4.4)",
      serverBc?.ca === true &&
        serverBc?.pathLength === 0 &&
        (serverKu?.usages & x509.KeyUsageFlags.keyCertSign) !== 0 &&
        serverBc?.critical === true,
      JSON.stringify(serverCertParsed.extensions.map((e) => ({ t: e.type, c: e.critical }))),
    );

    // --- authorize endpoint shape (M1) -------------------------------------------
    const jar = new CookieJar();
    const anonAuthorize = await jarFetch(jar, `${base}/authorize?response_type=code&client_id=${CLIENT_ID}&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&scope=openid&code_challenge=${pkcePair().challenge}&code_challenge_method=S256`);
    check(
      "authorize without a browser session redirects to /login with next",
      anonAuthorize.status === 302 &&
        (anonAuthorize.headers.get("location") ?? "").startsWith("/login?next="),
      anonAuthorize.headers.get("location") ?? "",
    );

    const badClient = await fetch(`${base}/authorize?response_type=code&client_id=evil&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&scope=openid`);
    check("authorize with unknown client_id -> 400 page (never redirect)", badClient.status === 400);

    const badRedirect = await fetch(`${base}/authorize?response_type=code&client_id=${CLIENT_ID}&redirect_uri=${encodeURIComponent("https://evil.example/cb")}&scope=openid`);
    check("authorize with non-allowlisted redirect_uri -> 400 page", badRedirect.status === 400);

    const noPkce = await fetch(`${base}/authorize?response_type=code&client_id=${CLIENT_ID}&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&scope=openid`, {
      redirect: "manual",
    });
    check(
      "authorize without PKCE -> error redirect invalid_request",
      noPkce.status === 302 &&
        (noPkce.headers.get("location") ?? "").startsWith(REDIRECT_URI) &&
        (noPkce.headers.get("location") ?? "").includes("error=invalid_request"),
      noPkce.headers.get("location") ?? "",
    );

    const plainPkce = await fetch(`${base}/authorize?response_type=code&client_id=${CLIENT_ID}&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&scope=openid&code_challenge=${pkcePair().challenge}&code_challenge_method=plain`, {
      redirect: "manual",
    });
    check(
      "authorize with code_challenge_method=plain -> invalid_request (S256 only)",
      plainPkce.status === 302 && (plainPkce.headers.get("location") ?? "").includes("error=invalid_request"),
      plainPkce.headers.get("location") ?? "",
    );

    // --- login form, CSRF, rate limit (M1) -----------------------------------------
    const loginPage = await jarFetch(jar, `${base}/login`);
    const loginHtml = await loginPage.text();
    const loginCsrf = hiddenValue(loginHtml, "csrf");
    check(
      "GET /login: 200 form + csrf cookie + matching hidden csrf + next field",
      loginPage.status === 200 &&
        jar.has("cacophony_csrf") &&
        loginCsrf.length > 0 &&
        jar.get("cacophony_csrf") === loginCsrf &&
        hiddenValue(loginHtml, "next").startsWith("/authorize"),
      `cookie=${jar.get("cacophony_csrf")} form=${loginCsrf}`,
    );

    const csrfless = await fetch(`${base}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ username: "helena", password: HELENA.password }).toString(),
    });
    check("POST /login without csrf cookie/field -> 403", csrfless.status === 403);

    const wrongPassword = await jarFetch(jar, `${base}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: HELENA.username,
        password: "wrong",
        csrf: loginCsrf,
        next: "/authorize",
      }).toString(),
    });
    check("POST /login with wrong password -> 401", wrongPassword.status === 401);

    const rateJar = new CookieJar();
    const rateLogin = await jarFetch(rateJar, `${base}/login`);
    const rateHtml = await rateLogin.text();
    const rateCsrf = hiddenValue(rateHtml, "csrf");
    let lastRateStatus = 0;
    for (let i = 0; i <= SMOKE_RATE_LIMIT; i++) {
      // v0.3.1: every 401 page re-issues the csrf pair (cookie + form), so
      // each retry must use the jar's CURRENT cookie value, not the first one.
      const csrfNow = rateJar.get("cacophony_csrf") ?? rateCsrf;
      const res = await jarFetch(rateJar, `${base}/login`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          username: "ratebait",
          password: "wrong",
          csrf: csrfNow,
          next: "/authorize",
        }).toString(),
      });
      lastRateStatus = res.status;
    }
    check(
      `login rate limit: 429 with Retry-After after ${SMOKE_RATE_LIMIT} failures`,
      lastRateStatus === 429,
      `status=${lastRateStatus}`,
    );

    // --- v0.3.1 regression: error pages must re-set the pre-session csrf cookie ------
    const csrfRetryJar = new CookieJar();
    const csrfPage = await jarFetch(csrfRetryJar, `${base}/login`);
    const csrfBefore = hiddenValue(await csrfPage.text(), "csrf");
    const badLogin = await jarFetch(csrfRetryJar, `${base}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ username: HELENA.username, password: "wrong", csrf: csrfBefore, next: "/authorize" }).toString(),
    });
    const csrfAfter = hiddenValue(await badLogin.text(), "csrf");
    check(
      "401 login page re-sets the pre-session csrf cookie to match its form (v0.3.1)",
      badLogin.status === 401 &&
        csrfAfter.length > 0 &&
        csrfRetryJar.get("cacophony_csrf") === csrfAfter &&
        csrfAfter !== csrfBefore,
      `cookie=${csrfRetryJar.get("cacophony_csrf")} form=${csrfAfter}`,
    );
    const retryLogin = await jarFetch(csrfRetryJar, `${base}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ username: HELENA.username, password: HELENA.password, csrf: csrfAfter, next: "/authorize" }).toString(),
    });
    check("retry after a wrong password using the fresh csrf -> 302", retryLogin.status === 302, `status=${retryLogin.status}`);

    // --- v0.3.1 regression: logging in as another user replaces the browser session --
    const switchJar = new CookieJar();
    const switchMalteFlow = await runFlow(base, { jar: switchJar, username: MALTE.username, password: MALTE.password, state: "switch-malte" });
    const malteSid = switchJar.get("cacophony_web") ?? "";
    const malteHsat = switchMalteFlow.tokenJson["hsat"] as string;
    const switchPage = await jarFetch(switchJar, `${base}/login`);
    const switchCsrf = hiddenValue(await switchPage.text(), "csrf");
    const switchLogin = await jarFetch(switchJar, `${base}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ username: HELENA.username, password: HELENA.password, csrf: switchCsrf, next: "/authorize" }).toString(),
    });
    const helenaSid = switchJar.get("cacophony_web") ?? "";
    check(
      "login as another user over a live session -> 302 with a NEW sid",
      switchLogin.status === 302 && malteSid.length > 0 && helenaSid.length > 0 && malteSid !== helenaSid,
      `old=${malteSid.slice(0, 6)} new=${helenaSid.slice(0, 6)}`,
    );
    const ghostParams = new URLSearchParams({
      response_type: "code",
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      scope: "openid",
      code_challenge: pkcePair().challenge,
      code_challenge_method: "S256",
    });
    const ghostAuthorize = await fetch(`${base}/authorize?${ghostParams.toString()}`, {
      headers: { Cookie: `cacophony_web=${malteSid}` },
      redirect: "manual",
    });
    check(
      "the replaced (previous user's) sid no longer authenticates",
      ghostAuthorize.status === 302 && (ghostAuthorize.headers.get("location") ?? "").startsWith("/login?next="),
      ghostAuthorize.headers.get("location") ?? "",
    );
    const switchConsentParams = new URLSearchParams({
      response_type: "code",
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      scope: "openid profile",
      code_challenge: pkcePair().challenge,
      code_challenge_method: "S256",
      prompt: "consent",
    });
    const switchConsent = await jarFetch(switchJar, `${base}/authorize?${switchConsentParams.toString()}`);
    const switchConsentHtml = await switchConsent.text();
    check(
      "authorize after the switch shows the NEW account (helena), not the old one (malte)",
      switchConsent.status === 200 &&
        switchConsentHtml.includes("helena@cacophony.test") &&
        !switchConsentHtml.includes("malte@cacophony.test"),
    );

    // --- v0.3.1 regression: invalid base64 in a CSR PEM -> 400, allowance intact ---
    const badBase64Pem = "-----BEGIN CERTIFICATE REQUEST-----\n!!!! not base64 !!!!\n-----END CERTIFICATE REQUEST-----";
    const badB64 = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { Authorization: `Bearer ${malteHsat}`, "Content-Type": "text/plain" },
      body: badBase64Pem,
    });
    check("ID-CSR with invalid base64 -> 400 (not 500)", badB64.status === 400, `status=${badB64.status}`);
    const malteCsr = await generateCsr("malte@cacophony.test", "sess-malte-1");
    const malteIssue = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { Authorization: `Bearer ${malteHsat}`, "Content-Type": "text/plain" },
      body: malteCsr.csrPem,
    });
    check(
      "rejected (invalid base64) CSR did not consume the initial allowance (valid CSR -> 201)",
      malteIssue.status === 201,
      `status=${malteIssue.status}`,
    );

    // --- full authorization code flow (M1, witnessed) --------------------------------
    const flow = await runFlow(base, { jar, state: "xyz-state-123", nonce: "first-nonce", clientHint: "smoke-test" });
    check(
      "witnessed login: consent rendered then code + state returned",
      flow.sawConsent && flow.code.length > 0 && flow.state === "xyz-state-123" && flow.reLogin,
      `consent=${flow.sawConsent} code=${flow.code.slice(0, 8)} state=${flow.state}`,
    );

    const sessionCookie = jar.has("cacophony_web");
    check("login established an HttpOnly server-side session cookie", sessionCookie);

    check(
      "token exchange: 200 with access_token, id_token, hsat + pending session record",
      flow.tokenStatus === 200 &&
        typeof flow.tokenJson["access_token"] === "string" &&
        flow.tokenJson["token_type"] === "Bearer" &&
        typeof flow.tokenJson["expires_in"] === "number" &&
        flow.tokenJson["scope"] === "openid profile" &&
        typeof flow.tokenJson["hsat"] === "string" &&
        flow.tokenJson["session"]?.["sessionId"] === null &&
        flow.tokenJson["session"]?.["initialIdCertIssued"] === false &&
        flow.tokenJson["session"]?.["clientHint"] === "smoke-test",
      JSON.stringify(flow.tokenJson["session"] ?? {}),
    );

    const claims = decodeJwt(flow.idToken);
    const sigOk = await verifyJwtAgainstJwk(flow.idToken, jwkX);
    const nowSec = Math.floor(Date.now() / 1000);
    check(
      "id_token: EdDSA + kid, signature verifies against JWKS, claims correct",
      flow.idToken.length > 0 &&
        claims.header["alg"] === "EdDSA" &&
        claims.header["kid"] === jwk["kid"] &&
        sigOk &&
        claims.claims["iss"] === base &&
        claims.claims["sub"] === "helena@cacophony.test" &&
        claims.claims["aud"] === CLIENT_ID &&
        claims.claims["nonce"] === "first-nonce" &&
        typeof claims.claims["auth_time"] === "number" &&
        nowSec - (claims.claims["auth_time"] as number) <= 5 &&
        (claims.claims["exp"] as number) > nowSec &&
        claims.claims["preferred_username"] === "helena" &&
        claims.claims["fid"] === "helena@cacophony.test",
      JSON.stringify(claims.claims),
    );

    const helenaToken = flow.tokenJson["hsat"] as string;
    const auth = { Authorization: `Bearer ${helenaToken}` };

    const userinfo = await fetch(`${base}/userinfo`, {
      headers: { Authorization: `Bearer ${flow.tokenJson["access_token"]}` },
    });
    const userinfoJson = (await userinfo.json()) as Record<string, string>;
    check(
      "userinfo with OP access token: sub + preferred_username + fid",
      userinfo.status === 200 &&
        userinfoJson["sub"] === "helena@cacophony.test" &&
        userinfoJson["preferred_username"] === "helena" &&
        userinfoJson["fid"] === "helena@cacophony.test",
      JSON.stringify(userinfoJson),
    );

    const userinfoHsat = await fetch(`${base}/userinfo`, { headers: auth });
    check("userinfo also accepts the HSAT (home server == OP)", userinfoHsat.status === 200);

    const userinfoBad = await fetch(`${base}/userinfo`, { headers: { Authorization: "Bearer nope" } });
    check("userinfo with invalid bearer -> 401", userinfoBad.status === 401);

    // PKCE / code negatives.
    const burnFlow = await runFlow(base, { jar, stopAtCode: true });
    const wrongVerifier2 = await postToken(base, {
      grant_type: "authorization_code",
      code: burnFlow.code,
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_verifier: "B".repeat(64),
    });
    check(
      "token with wrong code_verifier -> 400 invalid_grant",
      wrongVerifier2.status === 400 && wrongVerifier2.json["error"] === "invalid_grant",
      JSON.stringify(wrongVerifier2.json),
    );
    const burnedRetry = await postToken(base, {
      grant_type: "authorization_code",
      code: burnFlow.code,
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_verifier: burnFlow.verifier,
    });
    check("code burned after failed verifier attempt (no offline retries)", burnedRetry.status === 400);

    const reuseFlow = await runFlow(base, { jar });
    const reuse = await postToken(base, {
      grant_type: "authorization_code",
      code: reuseFlow.code,
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_verifier: reuseFlow.verifier,
    });
    check("code reuse after successful exchange -> 400 invalid_grant", reuse.status === 400 && reuse.json["error"] === "invalid_grant");

    const expiredFlow = await runFlow(base, { jar, stopAtCode: true });
    await sleep(SMOKE_CODE_TTL * 1000 + 400);
    const expiredCode = await postToken(base, {
      grant_type: "authorization_code",
      code: expiredFlow.code,
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_verifier: expiredFlow.verifier,
    });
    check("expired code -> 400 invalid_grant", expiredCode.status === 400 && expiredCode.json["error"] === "invalid_grant");

    const missingParams = await postToken(base, { grant_type: "authorization_code" });
    check("token with missing parameters -> 400 invalid_request", missingParams.status === 400 && missingParams.json["error"] === "invalid_request");

    const remembered = await runFlow(base, { jar });
    check("consent remembered: second authorize skips the consent page", remembered.sawConsent === false && remembered.reLogin === false);

    // --- v0.3.1 regression: prompt=none + stale max_age -> login_required redirect --
    // v0.6.2: the max_age comparison grants MAX_AGE_LEEWAY_S (5 s) for
    // second-granularity auth_time, so the session must be aged BEYOND the
    // leeway before this staleness assertion means anything.
    await sleep(5600);
    const staleNoneParams = new URLSearchParams({
      response_type: "code",
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      scope: "openid",
      code_challenge: pkcePair().challenge,
      code_challenge_method: "S256",
      prompt: "none",
      max_age: "0",
    });
    const staleNone = await jarFetch(jar, `${base}/authorize?${staleNoneParams.toString()}`);
    const staleNoneLoc = staleNone.headers.get("location") ?? "";
    check(
      "prompt=none with stale auth (max_age=0) -> redirect error login_required, never /login",
      staleNone.status === 302 &&
        staleNoneLoc.startsWith(REDIRECT_URI) &&
        new URL(staleNoneLoc).searchParams.get("error") === "login_required",
      staleNoneLoc,
    );

    // --- v0.6.2 regression: max_age=0 is not second-strict --------------------------
    // auth_time has SECOND granularity, so a password login completed in the
    // previous second must still satisfy max_age=0: v0.6.1 treated crossing a
    // second boundary between POST /login and GET /authorize as staleness and
    // bounced the just-authenticated browser (the sensitive-action flow,
    // prompt=login&max_age=0) straight back to /login.
    const leewayJar = new CookieJar();
    const leewayNext = `/authorize?${new URLSearchParams({
      response_type: "code",
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      scope: "openid profile",
      code_challenge: pkcePair().challenge,
      code_challenge_method: "S256",
      prompt: "login",
      max_age: "0",
      state: "leeway-1",
    }).toString()}`;
    const leewayFormHtml = await (await jarFetch(leewayJar, `${base}/login?next=${encodeURIComponent(leewayNext)}`)).text();
    const leewayLogin = await jarFetch(leewayJar, `${base}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: HELENA.username,
        password: HELENA.password,
        csrf: hiddenValue(leewayFormHtml, "csrf"),
        next: hiddenValue(leewayFormHtml, "next"),
      }).toString(),
    });
    check(
      "v0.6.2 setup: fresh login POST -> 302 to the /authorize continuation",
      leewayLogin.status === 302 && (leewayLogin.headers.get("location") ?? "") === leewayNext,
      `status=${leewayLogin.status} loc=${leewayLogin.headers.get("location") ?? ""}`,
    );
    await sleep(1200); // cross the second boundary: auth_time is 1-2 s in the past
    const leewayAuthorize = await jarFetch(leewayJar, `${base}${leewayNext}`);
    const leewayLoc = leewayAuthorize.headers.get("location") ?? "";
    check(
      "v0.6.2: prompt=login + max_age=0 with a 1.2 s-old login issues the code (no /login bounce)",
      leewayAuthorize.status === 302 &&
        leewayLoc.startsWith(REDIRECT_URI) &&
        (new URL(leewayLoc).searchParams.get("code") ?? "") !== "",
      `status=${leewayAuthorize.status} loc=${leewayLoc.slice(0, 60)}`,
    );
    const leewayNone = await jarFetch(leewayJar, `${base}/authorize?${new URLSearchParams({
      response_type: "code",
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      scope: "openid profile",
      code_challenge: pkcePair().challenge,
      code_challenge_method: "S256",
      prompt: "none",
      max_age: "0",
      state: "leeway-2",
    }).toString()}`);
    const leewayNoneLoc = leewayNone.headers.get("location") ?? "";
    check(
      "v0.6.2: prompt=none + max_age=0 with auth_time=now-1 -> code, not login_required",
      leewayNone.status === 302 &&
        leewayNoneLoc.startsWith(REDIRECT_URI) &&
        (new URL(leewayNoneLoc).searchParams.get("code") ?? "") !== "",
      `status=${leewayNone.status} loc=${leewayNoneLoc.slice(0, 60)}`,
    );

    // --- initial ID-Cert issuance (spec §6.7) ---------------------------------------
    const { csrPem, keys } = await generateCsr("helena@cacophony.test", "sess-helena-1");
    const issueResp = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "text/plain" },
      body: csrPem,
    });
    const issueJson = (await issueResp.json()) as { idCert?: string; error?: string };
    check(
      "initial ID-Cert issuance 201 with PEM (HSAT from the witnessed flow)",
      issueResp.status === 201 && (issueJson.idCert ?? "").startsWith("-----BEGIN CERTIFICATE-----"),
      issueJson.error,
    );

    const actorCert = new X509Certificate(issueJson.idCert!);
    check("actor ID-Cert: signed by server cert", actorCert.verify(serverCert.publicKey));
    check(
      "actor ID-Cert: subject carries FID, local name and session id",
      actorCert.subject.includes("helena@cacophony.test") &&
        actorCert.subject.includes("helena") &&
        actorCert.subject.includes("sess-helena-1"),
      actorCert.subject,
    );
    const csrSpki = await crypto.subtle.exportKey("spki", keys.publicKey);
    const csrKeyObject = createPublicKey({ key: Buffer.from(csrSpki), format: "der", type: "spki" });
    check("actor ID-Cert: public key matches CSR key", actorCert.publicKey.equals(csrKeyObject));
    const actorCertParsed = new x509.X509Certificate(issueJson.idCert!);
    const actorBc = actorCertParsed.extensions.find(
      (e) => e.type === "2.5.29.19",
    ) as x509.BasicConstraintsExtension | undefined;
    const actorKu = actorCertParsed.extensions.find(
      (e) => e.type === "2.5.29.15",
    ) as x509.KeyUsagesExtension | undefined;
    check(
      "actor ID-Cert: CA false/omitted, digitalSignature set, keyCertSign unset, critical (spec §4.4)",
      (actorBc === undefined || (actorBc.ca === false && actorBc.critical)) &&
        (actorKu !== undefined &&
          (actorKu.usages & x509.KeyUsageFlags.digitalSignature) !== 0 &&
          (actorKu.usages & x509.KeyUsageFlags.keyCertSign) === 0 &&
          actorKu.critical),
      JSON.stringify(actorCertParsed.extensions.map((e) => ({ t: e.type, c: e.critical }))),
    );

    const sessionsResp = await fetch(`${core}/sessions`, { headers: auth });
    const sessionsJson = (await sessionsResp.json()) as Array<{
      sessionId?: string | null;
      idCertSerial?: number | null;
      initialIdCertIssued?: boolean;
      clientHint?: string;
    }>;
    check(
      "session record: session id bound from CSR uniqueIdentifier + serial (spec §6.4.1)",
      sessionsResp.status === 200 &&
        sessionsJson.some(
          (s) =>
            s.sessionId === "sess-helena-1" &&
            s.initialIdCertIssued === true &&
            typeof s.idCertSerial === "number" &&
            Number.isSafeInteger(s.idCertSerial!) &&
            s.clientHint === "smoke-test",
        ),
      JSON.stringify(sessionsJson),
    );

    // --- sensitive-action gate on additional issuance (spec §6.6) -------------------
    const secondIssue = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "text/plain" },
      body: csrPem,
    });
    const sensitiveChallenge = (await secondIssue.json()) as {
      type?: string;
      nonce?: string;
      max_auth_age?: number;
    };
    check(
      "additional issuance -> 401 sensitive_action_required with nonce (32-64 printable) + max_auth_age",
      secondIssue.status === 401 &&
        sensitiveChallenge.type === "sensitive_action_required" &&
        typeof sensitiveChallenge.nonce === "string" &&
        sensitiveChallenge.nonce.length >= 32 &&
        sensitiveChallenge.nonce.length <= 64 &&
        /^[\x21-\x7e]+$/.test(sensitiveChallenge.nonce!) &&
        sensitiveChallenge.max_auth_age === SMOKE_MAX_AUTH_AGE,
      JSON.stringify(sensitiveChallenge),
    );

    const sensitiveRetry = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "text/plain", "X-P2-Sensitive-Solution": "not.a.jwt" },
      body: csrPem,
    });
    check("sensitive-action proof: malformed solution -> 403 (spec §6.6.3)", sensitiveRetry.status === 403);

    // v0.3.1 regression: a JSON-null JWT header used to crash the verifier with a
    // TypeError outside the try/catch (500); it must be a clean 403.
    const nullHeaderJwt = "bnVsbA.e30.AAAAAA"; // header: JSON null; claims: {}
    const nullHeader = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "text/plain", "X-P2-Sensitive-Solution": nullHeaderJwt },
      body: csrPem,
    });
    check(
      "sensitive-action proof with a JSON-null JWT header -> 403 (not 500)",
      nullHeader.status === 403,
      `status=${nullHeader.status}`,
    );

    // beta.16 prose route spelling for initial issuance
    const generateAlias = await fetch(`${core}/idcert/generate`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "text/plain" },
      body: csrPem,
    });
    check("POST /idcert/generate alias reaches the same gate", generateAlias.status === 401);

    // --- same-key renewal (spec §9.1) --------------------------------------------------
    const renewOtherKey = await generateCsr("helena@cacophony.test", "sess-helena-1");
    const renewBad = await fetch(`${core}/idcert`, {
      method: "PUT",
      headers: { ...auth, "Content-Type": "text/plain" },
      body: renewOtherKey.csrPem,
    });
    check("renewal with different keying material rejected 400", renewBad.status === 400);

    const renewWrongSession = await generateCsr("helena@cacophony.test", "sess-other");
    const renewWrong = await fetch(`${core}/idcert`, {
      method: "PUT",
      headers: { ...auth, "Content-Type": "text/plain" },
      body: renewWrongSession.csrPem,
    });
    check("renewal with foreign session id rejected 400", renewWrong.status === 400);

    const { csrPem: renewPem } = await generateCsr("helena@cacophony.test", "sess-helena-1", keys);
    const renewResp = await fetch(`${core}/idcert`, {
      method: "PUT",
      headers: { ...auth, "Content-Type": "text/plain" },
      body: renewPem,
    });
    const renewJson = (await renewResp.json()) as { idCert?: string; error?: string };
    check(
      "same-key renewal 200 with new PEM",
      renewResp.status === 200 && (renewJson.idCert ?? "").startsWith("-----BEGIN CERTIFICATE-----"),
      renewJson.error,
    );
    const renewedCert = new X509Certificate(renewJson.idCert!);
    check("renewed cert signed by server cert", renewedCert.verify(serverCert.publicKey));
    check(
      "renewed cert keeps the same session id",
      renewedCert.subject.includes("sess-helena-1"),
      renewedCert.subject,
    );

    const actorCertsResp = await fetch(`${core}/idcert/actor/helena@cacophony.test`);
    const actorCertsJson = (await actorCertsResp.json()) as Array<{
      idCertPem?: string;
      invalidatedAt?: string;
      cacheNotValidBefore?: string;
      cacheNotValidAfter?: string;
      cacheSignature?: string;
    }>;
    const superseded = actorCertsJson.find((entry) => entry.invalidatedAt !== undefined);
    const supersededInput = superseded
      ? cacheSigInput(superseded.idCertPem!, superseded.cacheNotValidBefore!, superseded.cacheNotValidAfter!, superseded.invalidatedAt)
      : "";
    const supersededOk = superseded
      ? verifySignature(
          null,
          Buffer.from(supersededInput),
          serverCert.publicKey,
          Buffer.from(superseded.cacheSignature!, "hex"),
        )
      : false;
    check(
      "GET /idcert/actor: renewal supersedes old cert (invalidatedAt) + cacheSig covers invalidatedAt",
      actorCertsResp.status === 200 &&
        actorCertsJson.length === 2 &&
        Boolean(superseded) &&
        supersededOk,
      JSON.stringify(actorCertsJson.map((e) => ({ inv: e.invalidatedAt }))),
    );

    // --- key trial challenge strings (spec §4.6) ---------------------------------------
    const challengeResp = await fetch(`${core}/session/auth`);
    const challengeJson = (await challengeResp.json()) as { trial?: string; expires?: string };
    let trialValid = false;
    let trialCanonical = false;
    let trialObj: Record<string, string | number> | null = null;
    try {
      trialObj = JSON.parse(challengeJson.trial ?? "");
      trialValid =
        (trialObj as { context?: string }).context === "polyproto.core.v1.keytrial" &&
        typeof (trialObj as { requesting_server?: string }).requesting_server === "string" &&
        typeof (trialObj as { nonce?: string }).nonce === "string" &&
        (trialObj as { nonce?: string }).nonce!.length >= 32 &&
        /^[\x21-\x7e]+$/.test((trialObj as { nonce?: string }).nonce!);
      // The server must send the challenge in exact JCS form (sorted keys).
      const keysSorted = Object.keys(trialObj!).sort();
      trialCanonical = challengeJson.trial === `{${keysSorted.map((k) => `${JSON.stringify(k)}:${JSON.stringify(trialObj![k])}`).join(",")}}`;
    } catch {
      // left false
    }
    check(
      "GET /session/auth: JCS challenge {context, requesting_server, nonce, expires}",
      challengeResp.status === 200 && trialValid && trialCanonical,
      challengeJson.trial,
    );
    check(
      "KeyTrial.expires serialized as u64 JSON string (SDK u64_json_string)",
      typeof challengeJson.expires === "string" && /^\d+$/.test(challengeJson.expires ?? ""),
    );

    const trialLocal = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: "a".repeat(128), fid: "helena@cacophony.test", serialNumber: 1 }),
    });
    // v0.7.0: local actors DO complete key trials here now (§12.2.1 leg) —
    // but a garbage signature over a bogus serial never passes, and a local
    // completion NEVER mints a session token (no FSAT in the response).
    check(
      "POST /session/auth: local actor with a bogus signature/serial -> 403, no token minted",
      trialLocal.status === 403,
    );
    // Mint a fresh trial right before the POST: the completion handler
    // refuses to do ANY outbound s2s work unless an unexpired, unused trial
    // is outstanding (SSRF-amplifier fix), so the 502 must be reachable.
    await fetch(`${core}/session/auth`);
    const trialForeign = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: "a".repeat(128), fid: "you@unreachable.test", serialNumber: 1 }),
    });
    check(
      "POST /session/auth: unreachable foreign home server -> 502 (mapped host override is a dead port)",
      trialForeign.status === 502,
      `status=${trialForeign.status}`,
    );

    // Regression (v0.5.1): non-string body fields must answer 400, not 500.
    const badFidType = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: "a".repeat(128), fid: 123, serialNumber: 1 }),
    });
    check(
      "POST /session/auth with non-string fid (123) -> 400, not 500",
      badFidType.status === 400,
      `status=${badFidType.status}`,
    );
    const badSigType = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: { not: "a string" }, fid: "helena@homea.test", serialNumber: 1 }),
    });
    check(
      "POST /session/auth with non-string signature -> 400",
      badSigType.status === 400,
      `status=${badSigType.status}`,
    );
    const badSerialType = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: "a".repeat(128), fid: "helena@homea.test", serialNumber: { bad: true } }),
    });
    check(
      "POST /session/auth with object serialNumber -> 400",
      badSerialType.status === 400,
      `status=${badSerialType.status}`,
    );
    const badSigShape = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: "tooshort", fid: "helena@homea.test", serialNumber: 1 }),
    });
    check(
      "POST /session/auth with wrong-size signature -> 400 (type/shape validation)",
      badSigShape.status === 400,
      `status=${badSigShape.status}`,
    );

    // --- RawR (spec §12.6 + OpenAPI error contract) -------------------------------------
    const accessPublic = encodeURIComponent(JSON.stringify({ private: false, public: true }));
    const uploadResp = await fetch(`${core}/resource/hello.txt?resourceAccessProperties=${accessPublic}`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "text/plain" },
      body: "hello cacophony",
    });
    check("upload public resource 204", uploadResp.status === 204);

    const readResp = await fetch(`${core}/resource/hello.txt`);
    check(
      "anonymous read of public resource echoes stored content-type",
      readResp.status === 200 &&
        (await readResp.text()) === "hello cacophony" &&
        (readResp.headers.get("Content-Type") ?? "").startsWith("text/plain"),
    );

    const proseUri = await fetch(`${base}/.p2/core/resource/hello.txt`);
    check("prose resource URI /.p2/core/resource/<rid> resolves", proseUri.status === 200);

    const dupResp = await fetch(`${core}/resource/hello.txt?resourceAccessProperties=${accessPublic}`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "text/plain" },
      body: "hello again",
    });
    check(
      "duplicate own RID -> 409 text/plain DUPLICATE_RID (OpenAPI enum)",
      dupResp.status === 409 && (await dupResp.text()) === "DUPLICATE_RID",
    );

    const longRid = "a".repeat(129);
    const longResp = await fetch(`${core}/resource/${longRid}?resourceAccessProperties=${accessPublic}`, {
      method: "POST",
      headers: auth,
      body: "x",
    });
    const longJson = (await longResp.json()) as { reason?: string; charLimit?: number };
    check(
      "RID above charLimit -> 414 JSON {reason: RID_TOO_LONG, charLimit}",
      longResp.status === 414 && longJson.reason === "RID_TOO_LONG" && longJson.charLimit === 128,
      JSON.stringify(longJson),
    );

    const accessPrivate = encodeURIComponent(JSON.stringify({ private: true, public: false }));
    const secretResp = await fetch(`${core}/resource/secret.txt?resourceAccessProperties=${accessPrivate}`, {
      method: "POST",
      headers: auth,
      body: "classified material",
    });
    check("upload private resource 204", secretResp.status === 204);

    const anonSecret = await fetch(`${core}/resource/secret.txt`);
    const anonSecretInfo = await fetch(`${core}/resource/secret.txt/info/`);
    check(
      "anonymous read/info of private resource is ambiguous 404",
      anonSecret.status === 404 && anonSecretInfo.status === 404,
    );

    const ownerSecret = await fetch(`${core}/resource/secret.txt`, { headers: auth });
    check("owner reads private resource", ownerSecret.status === 200);

    // malte authenticates through the full witnessed flow as well.
    const malteJar = new CookieJar();
    const malteFlow = await runFlow(base, {
      jar: malteJar,
      state: "malte-state",
      username: MALTE.username,
      password: MALTE.password,
    });
    const malteToken = malteFlow.tokenJson["hsat"] as string;
    const malteAuth = { Authorization: `Bearer ${malteToken}` };

    const malteUpload = await fetch(`${core}/resource/hello.txt?resourceAccessProperties=${accessPublic}`, {
      method: "POST",
      headers: { ...malteAuth, "Content-Type": "text/plain" },
      body: "malte hijack",
    });
    check(
      "upload to another actor's RID is ambiguous 404 (never DUPLICATE_RID)",
      malteUpload.status === 404,
    );

    const malteSecret = await fetch(`${core}/resource/secret.txt`, { headers: malteAuth });
    check("non-allowlisted local actor gets 404", malteSecret.status === 404);

    const modifyResp = await fetch(`${core}/resource/secret.txt`, {
      method: "PUT",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({ private: true, public: false, allowlist: ["malte@cacophony.test"] }),
    });
    const malteAfter = await fetch(`${core}/resource/secret.txt`, { headers: malteAuth });
    check("allowlisted actor reads after PUT ACL", modifyResp.status === 204 && malteAfter.status === 200);

    const infoResp = await fetch(`${core}/resource/secret.txt/info/`, { headers: auth });
    const infoJson = (await infoResp.json()) as Array<{ resourceId?: string; size?: number }>;
    check(
      "resource info endpoint returns ResourceInformation array",
      infoResp.status === 200 && infoJson[0]?.resourceId === "secret.txt" && infoJson[0]?.size === "classified material".length,
    );

    // list default limit 50 + sorting
    for (let i = 0; i < 3; i++) {
      await fetch(`${core}/resource/blob-${i}?resourceAccessProperties=${accessPublic}`, {
        method: "POST",
        headers: auth,
        body: "x".repeat(i + 1),
      });
    }
    const listSorted = await fetch(`${core}/resource/resources?sort=SizeAsc`, { headers: auth });
    const listSortedJson = (await listSorted.json()) as Array<{ resourceInformation?: { resourceId?: string; size?: number } }>;
    const sizes = listSortedJson.map((e) => e.resourceInformation?.size ?? 0);
    check(
      "resource list supports sort=SizeAsc (OpenAPI ResourceListSorting)",
      listSorted.status === 200 && sizes.length === 5 && sizes.every((s, i) => i === 0 || sizes[i - 1]! <= s!),
      JSON.stringify(sizes),
    );
    const listLimited = await fetch(`${core}/resource/resources?limit=2`, { headers: auth });
    const listLimitedJson = (await listLimited.json()) as unknown[];
    check("resource list honors limit param", listLimited.status === 200 && listLimitedJson.length === 2);

    const usageResp = await fetch(`${core}/resource/usage`, { headers: auth });
    const usageJson = (await usageResp.json()) as { used?: number; limit?: number };
    check(
      "usage reports {limit, used}",
      usageResp.status === 200 &&
        usageJson.used === 15 + "classified material".length + 1 + 2 + 3 &&
        (usageJson.limit ?? 0) > 0,
      `used=${usageJson.used}`,
    );

    const makePublic = await fetch(`${core}/resource/secret.txt`, {
      method: "PUT",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({ private: false, public: true }),
    });
    const anonAfterPublic = await fetch(`${core}/resource/secret.txt`);
    check("public ACL change: anonymous read works", makePublic.status === 204 && anonAfterPublic.status === 200);

    const deleteResp = await fetch(`${core}/resource/secret.txt`, { method: "DELETE", headers: auth });
    const afterDelete = await fetch(`${core}/resource/secret.txt`);
    const deleteForeign = await fetch(`${core}/resource/hello.txt`, {
      method: "DELETE",
      headers: malteAuth,
    });
    check(
      "delete: 204 then 404; deleting another actor's resource is ambiguous 404",
      deleteResp.status === 204 && afterDelete.status === 404 && deleteForeign.status === 404,
    );

    // --- sensitive actions, the real gate (spec §6.6) --------------------------------------
    await sleep(1100); // guarantee auth_time second-tick difference for re-auth assertions

    // Happy path: challenge -> prompt=login flow with nonce -> retry with proof.
    const challenge1 = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "text/plain" },
      body: (await generateCsr("helena@cacophony.test", "sess-helena-2")).csrPem,
    });
    const challenge1Json = (await challenge1.json()) as { nonce?: string };
    const nonceA = challenge1Json.nonce!;
    const csr2 = await generateCsr("helena@cacophony.test", "sess-helena-2");
    const proofFlowA = await runFlow(base, {
      jar,
      scope: "openid",
      nonce: nonceA,
      state: "sensitive-1",
      prompt: "login",
      maxAge: "0",
    });
    const tokenA = proofFlowA.idToken;
    const claimsA = decodeJwt(tokenA);
    const authTimeA = claimsA.claims["auth_time"] as number;
    const authTimeFirst = claims.claims["auth_time"] as number;
    check(
      "prompt=login forces re-authentication (auth_time refreshed in the ID token)",
      claimsA.claims["nonce"] === nonceA && authTimeA > authTimeFirst,
      `A=${authTimeA} first=${authTimeFirst}`,
    );

    const solved = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "text/plain", "X-P2-Sensitive-Solution": tokenA },
      body: csr2.csrPem,
    });
    const solvedJson = (await solved.json()) as { idCert?: string };
    check(
      "sensitive action solved with a fresh ID token -> additional ID-Cert issued",
      solved.status === 201 && (solvedJson.idCert ?? "").startsWith("-----BEGIN CERTIFICATE-----"),
      JSON.stringify(solvedJson),
    );

    // Replay the same proof: nonce is single-use.
    const replay = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "text/plain", "X-P2-Sensitive-Solution": tokenA },
      body: csr2.csrPem,
    });
    check("sensitive action nonce replay -> 403 (single-use)", replay.status === 403);

    // The token exchange of the sensitive flow minted a new HSAT (side session).
    const hsat2 = proofFlowA.tokenJson["hsat"] as string;
    const auth2 = { Authorization: `Bearer ${hsat2}` };

    // Consume hsat2's initial allowance so it also sits behind the gate.
    const burnCsr = await generateCsr("helena@cacophony.test", "sess-helena-3");
    const burn = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth2, "Content-Type": "text/plain" },
      body: burnCsr.csrPem,
    });
    check("side-effect HSAT (from the proof flow) carries its own initial allowance", burn.status === 201);

    // Foreign-session nonce: proof minted for hsat2's challenge, presented via hsat1.
    const challenge2 = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth2, "Content-Type": "text/plain" },
      body: burnCsr.csrPem,
    });
    const nonceB = ((await challenge2.json()) as { nonce?: string }).nonce!;
    const proofFlowB = await runFlow(base, {
      jar,
      scope: "openid",
      nonce: nonceB,
      prompt: "login",
      maxAge: "0",
    });
    const tokenB = proofFlowB.idToken;
    const foreignPresent = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "text/plain", "X-P2-Sensitive-Solution": tokenB },
      body: csr2.csrPem,
    });
    check(
      "nonce issued to another session's HSAT -> 403 (challenge is session-bound)",
      foreignPresent.status === 403,
    );
    const csrForeignOk = await generateCsr("helena@cacophony.test", "sess-helena-3b");
    const correctSession = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth2, "Content-Type": "text/plain", "X-P2-Sensitive-Solution": tokenB },
      body: csrForeignOk.csrPem,
    });
    check(
      "the same proof on its own session -> 201",
      correctSession.status === 201,
    );
    const hsat3 = proofFlowB.tokenJson["hsat"] as string;

    // Tampered signature: rejected, and the nonce is NOT burned by failed attempts.
    const burnCsr2 = await generateCsr("helena@cacophony.test", "sess-helena-4");
    const burn2 = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { Authorization: `Bearer ${hsat3}`, "Content-Type": "text/plain" },
      body: burnCsr2.csrPem,
    });
    check("third HSAT also carries an initial allowance", burn2.status === 201);
    const auth3 = { Authorization: `Bearer ${hsat3}` };
    const challenge3 = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth3, "Content-Type": "text/plain" },
      body: burnCsr2.csrPem,
    });
    const nonceD = ((await challenge3.json()) as { nonce?: string }).nonce!;
    const proofFlowD = await runFlow(base, {
      jar,
      scope: "openid",
      nonce: nonceD,
      prompt: "login",
      maxAge: "0",
    });
    const tokenD = proofFlowD.idToken;
    const partsD = tokenD.split(".");
    const tampered = `${partsD[0]}.${partsD[1]}.${"A".repeat(86)}`;
    const tamperResp = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth3, "Content-Type": "text/plain", "X-P2-Sensitive-Solution": tampered },
      body: burnCsr2.csrPem,
    });
    check("tampered ID token signature -> 403", tamperResp.status === 403);
    const csrTamperOk = await generateCsr("helena@cacophony.test", "sess-helena-4b");
    const tamperRetry = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth3, "Content-Type": "text/plain", "X-P2-Sensitive-Solution": tokenD },
      body: csrTamperOk.csrPem,
    });
    check("failed proofs do not burn the nonce (valid retry still works)", tamperRetry.status === 201);

    // Expired nonce (challenge_ttl_s = 2): proof obtained in time, submitted late.
    const challenge4 = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth3, "Content-Type": "text/plain" },
      body: burnCsr2.csrPem,
    });
    const nonceE = ((await challenge4.json()) as { nonce?: string }).nonce!;
    const proofFlowE = await runFlow(base, {
      jar,
      scope: "openid",
      nonce: nonceE,
      prompt: "login",
      maxAge: "0",
    });
    await sleep(SMOKE_CHALLENGE_TTL * 1000 + 700);
    const expiredNonce = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth3, "Content-Type": "text/plain", "X-P2-Sensitive-Solution": proofFlowE.idToken },
      body: burnCsr2.csrPem,
    });
    check("expired challenge nonce -> 403", expiredNonce.status === 403);

    // Stale auth_time (max_auth_age_s = 6): session logged in 7+s ago, no prompt=login.
    const staleJar = new CookieJar();
    const staleLogin = await runFlow(base, { jar: staleJar, state: "stale-login" });
    void staleLogin;
    await sleep(SMOKE_MAX_AUTH_AGE * 1000 + 1000);
    const challenge5 = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "text/plain" },
      body: csr2.csrPem,
    });
    const nonceF = ((await challenge5.json()) as { nonce?: string }).nonce!;
    const proofFlowF = await runFlow(base, {
      jar: staleJar,
      scope: "openid",
      nonce: nonceF,
      // no prompt=login: the session's auth_time is 7+s old now
    });
    const staleClaims = decodeJwt(proofFlowF.idToken);
    const staleResp = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "text/plain", "X-P2-Sensitive-Solution": proofFlowF.idToken },
      body: csr2.csrPem,
    });
    const staleDetail = JSON.stringify(staleClaims.claims["auth_time"]);
    check(
      `auth_time older than max_auth_age (${SMOKE_MAX_AUTH_AGE}s) -> 403`,
      staleResp.status === 403,
      `auth_time=${staleDetail}`,
    );

    // --- M2: outbound s2s federation + key-trial completion (spec §6.8) ----------
    // The home-a instance (child2, domain homea.test) is the actor's HOME
    // server; this main instance is the FOREIGN server they authenticate on.
    // Everything below goes over the wire between the two instances.

    // 1. On homea: mint an HSAT + actor ID-Cert for helena@homea.test.
    const homeaLogin = await fetch(`${devBase}/.p2/dev/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fid: `helena@${HOME_A}` }),
    });
    const homeaJson = (await homeaLogin.json()) as { hsat?: string };
    const homeaAuth = { Authorization: `Bearer ${homeaJson.hsat}` };
    const csrA = await generateCsr(`helena@${HOME_A}`, "smoke-m2-session-01");
    const issueA = await fetch(`${devBase}/.p2/core/v1/idcert/generate`, {
      method: "POST",
      headers: { ...homeaAuth, "Content-Type": "text/plain" },
      body: csrA.csrPem,
    });
    const issueAJson = (await issueA.json()) as { idCert?: string };
    check(
      "home-a instance issues the actor ID-Cert (its own CA, dev login)",
      issueA.status === 201 && Boolean(issueAJson.idCert),
      `status=${issueA.status}`,
    );
    const certA = new X509Certificate(issueAJson.idCert!);
    const serialA = BigInt(`0x${certA.serialNumber}`).toString(10);

    // 2. Full key trial on this instance: challenge -> sign with the actor's
    //    private key -> completion; the server must fetch + verify the cert
    //    chain from homea over outbound s2s and mint an FSAT (§6.8).
    const chalM2 = await fetch(`${core}/session/auth`);
    const chalM2Json = (await chalM2.json()) as { trial?: string };
    const sigM2 = await crypto.subtle.sign("Ed25519", csrA.keys.privateKey, Buffer.from(chalM2Json.trial!, "utf8"));
    const sigM2Hex = Buffer.from(sigM2).toString("hex");
    const completeM2 = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: sigM2Hex, fid: `helena@${HOME_A}`, serialNumber: Number(serialA) }),
    });
    const completeM2Json = (await completeM2.json()) as {
      fsat?: string;
      session?: { sessionId?: string; idCertSerial?: number; initialIdCertIssued?: boolean };
    };
    check(
      "POST /session/auth: full s2s key trial -> 200 + FSAT + bound foreign session (§6.8)",
      completeM2.status === 200 &&
        typeof completeM2Json.fsat === "string" &&
        completeM2Json.session?.sessionId === "smoke-m2-session-01" &&
        completeM2Json.session?.idCertSerial === Number(serialA) &&
        completeM2Json.session?.initialIdCertIssued === true,
      JSON.stringify({ status: completeM2.status, session: completeM2Json.session }),
    );
    const fsatAuth = { Authorization: `Bearer ${completeM2Json.fsat}` };

    // 3. The FSAT authenticates the foreign actor on authenticated routes.
    const foreignSessionsResp = await fetch(`${core}/sessions`, { headers: fsatAuth });
    const foreignSessionsJson = (await foreignSessionsResp.json()) as Array<{ sessionId?: string }>;
    check(
      "FSAT lists the foreign session via GET /sessions (session never pending)",
      foreignSessionsResp.status === 200 &&
        foreignSessionsJson.some((s) => s.sessionId === "smoke-m2-session-01"),
      JSON.stringify(foreignSessionsJson),
    );

    // 4. Home-server-only actions stay home-only for foreign actors.
    const foreignCsr = await generateCsr(`helena@${HOME_A}`, "smoke-m2-session-02");
    const foreignIssue = await fetch(`${core}/idcert/generate`, {
      method: "POST",
      headers: { ...fsatAuth, "Content-Type": "text/plain" },
      body: foreignCsr.csrPem,
    });
    check("foreign actor cannot receive ID-Certs here (403, §6.8)", foreignIssue.status === 403);
    const foreignUpload = await fetch(`${core}/resource/foreign-upload.txt?resourceAccessProperties=${accessPublic}`, {
      method: "POST",
      headers: { ...fsatAuth, "Content-Type": "text/plain" },
      body: "foreign upload",
    });
    check(
      "foreign actor cannot upload RawR on this instance (UPLOAD_FORBIDDEN, §7.3.1)",
      foreignUpload.status === 403 && (await foreignUpload.text()) === "UPLOAD_FORBIDDEN",
    );

    // 5. RawR ACLs federate: a locally-owned private resource allowlisting the
    //    foreign actor is readable with their FSAT — and stays ambiguous-404
    //    for everyone else.
    const accessFriend = encodeURIComponent(
      JSON.stringify({ private: true, public: false, allowlist: [`helena@${HOME_A}`] }),
    );
    const friendResp = await fetch(`${core}/resource/for-friend.bin?resourceAccessProperties=${accessFriend}`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/octet-stream" },
      body: "secret for my friend",
    });
    const friendRead = await fetch(`${core}/resource/for-friend.bin`, { headers: fsatAuth });
    const friendAnonymous = await fetch(`${core}/resource/for-friend.bin`);
    check(
      "allowlisted foreign actor reads the private resource with the FSAT; anonymous gets the ambiguous 404",
      friendResp.status === 204 &&
        friendRead.status === 200 &&
        (await friendRead.text()) === "secret for my friend" &&
        friendAnonymous.status === 404,
      `upload=${friendResp.status} read=${friendRead.status} anon=${friendAnonymous.status}`,
    );

    // 6. Negative: replayed completion (same trial, same signature) is dead.
    const replayM2 = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: sigM2Hex, fid: `helena@${HOME_A}`, serialNumber: Number(serialA) }),
    });
    check("replayed key trial completion -> 403 (trials are single-use)", replayM2.status === 403);

    // 7. Negative: corrupted signature over a fresh trial.
    const chalM2b = await fetch(`${core}/session/auth`);
    const chalM2bJson = (await chalM2b.json()) as { trial?: string };
    const sigM2b = await crypto.subtle.sign("Ed25519", csrA.keys.privateKey, Buffer.from(chalM2bJson.trial!, "utf8"));
    const sigM2bHex = Buffer.from(sigM2b).toString("hex");
    const corruptedHex = (sigM2bHex.startsWith("0") ? "1" : "0") + sigM2bHex.slice(1);
    const badSig = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: corruptedHex, fid: `helena@${HOME_A}`, serialNumber: Number(serialA) }),
    });
    check("corrupted key-trial signature -> 403", badSig.status === 403);

    // 8. Negative: unknown certificate serial (fresh trial, valid signature,
    //    serial that does not exist on the home server).
    const chalM2c = await fetch(`${core}/session/auth`);
    const chalM2cJson = (await chalM2c.json()) as { trial?: string };
    const sigM2c = await crypto.subtle.sign("Ed25519", csrA.keys.privateKey, Buffer.from(chalM2cJson.trial!, "utf8"));
    const unknownSerial = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        signature: Buffer.from(sigM2c).toString("hex"),
        fid: `helena@${HOME_A}`,
        serialNumber: Number(serialA) + 12345,
      }),
    });
    check("unknown certificate serial on the home server -> 403", unknownSerial.status === 403);

    // 9. Negative: expired challenge (keytrial_ttl_s = 3): fetch, wait, sign
    //    and submit — the trial is gone.
    const chalM2d = await fetch(`${core}/session/auth`);
    const chalM2dJson = (await chalM2d.json()) as { trial?: string };
    await sleep(SMOKE_KEYTRIAL_TTL * 1000 + 1200);
    const sigM2d = await crypto.subtle.sign("Ed25519", csrA.keys.privateKey, Buffer.from(chalM2dJson.trial!, "utf8"));
    const expiredTrial = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        signature: Buffer.from(sigM2d).toString("hex"),
        fid: `helena@${HOME_A}`,
        serialNumber: Number(serialA),
      }),
    });
    check("expired key-trial challenge -> 403 (§4.6 expires)", expiredTrial.status === 403);

    // 10. A second completed trial REPLACES the active FSAT for the same
    //     certificate (§6.4: one active access token per session).
    const chalM2e = await fetch(`${core}/session/auth`);
    const chalM2eJson = (await chalM2e.json()) as { trial?: string };
    const sigM2e = await crypto.subtle.sign("Ed25519", csrA.keys.privateKey, Buffer.from(chalM2eJson.trial!, "utf8"));
    const completeM2e = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        signature: Buffer.from(sigM2e).toString("hex"),
        fid: `helena@${HOME_A}`,
        serialNumber: Number(serialA),
      }),
    });
    const completeM2eJson = (await completeM2e.json()) as { fsat?: string };
    const fsat2Auth = { Authorization: `Bearer ${completeM2eJson.fsat}` };
    const oldFsatResp = await fetch(`${core}/sessions`, { headers: fsatAuth });
    const newFsatsResp = await fetch(`${core}/sessions`, { headers: fsat2Auth });
    const newFsatsJson = (await newFsatsResp.json()) as Array<{ sessionId?: string }>;
    check(
      "second key trial for the same cert replaces the FSAT (§6.4 one active token per session)",
      completeM2e.status === 200 &&
        oldFsatResp.status === 401 &&
        newFsatsResp.status === 200 &&
        newFsatsJson.filter((s) => s.sessionId === "smoke-m2-session-01").length === 1,
      `second=${completeM2e.status} oldFsat=${oldFsatResp.status}`,
    );

    // 11. Revocation of the foreign session by session id (from the owner).
    const revokeForeign = await fetch(`${core}/session/smoke-m2-session-01`, {
      method: "DELETE",
      headers: fsat2Auth,
    });
    const deadFsat = await fetch(`${core}/sessions`, { headers: fsat2Auth });
    check(
      "DELETE /session/{id} revokes the foreign session; the FSAT dies synchronously",
      revokeForeign.status === 204 && deadFsat.status === 401,
      `revoke=${revokeForeign.status} after=${deadFsat.status}`,
    );

    // 12. §4.6 transparency registry: completed trials for this actor are
    //     publicly verifiable after expiry; other actors see nothing. (Both
    //     completed trials — steps 2 and 10 — must have expired first.)
    await sleep(SMOKE_KEYTRIAL_TTL * 1000 + 2500);
    const registryM2 = await fetch(`${core}/keytrial/helena@${HOME_A}`);
    const registryM2Json = (await registryM2.json().catch(() => null)) as
      | Array<{ keyTrial?: { trial?: string }; keyTrialCompletion?: Array<{ fid?: string; signature?: string }> }>
      | null;
    const registryOther = await fetch(`${core}/keytrial/malte@cacophony.test`);
    check(
      "GET /keytrial/{fid}: completed trials public after expiry, scoped to the actor; others see 204",
      registryM2.status === 200 &&
        (registryM2Json?.length ?? 0) >= 2 &&
        registryM2Json!.every(
          (entry) =>
            (entry.keyTrialCompletion?.length ?? 0) > 0 &&
            entry.keyTrialCompletion!.every((k) => k.fid === `helena@${HOME_A}`) &&
            /^[0-9a-f]{128}$/.test(entry.keyTrialCompletion![0]!.signature ?? ""),
        ) &&
        registryOther.status === 204,
      JSON.stringify(registryM2Json),
    );

    // 13. Negative: a foreign server whose ID-Cert DCs do not match its domain
    //     (§5.2 rule 5) must never be trusted. The stub serves the MAIN
    //     instance's genuine server ID-Cert (DCs = cacophony.test) under the
    //     domain evil.test — chain and signature are fine, the DCs are not.
    //     Regression (v0.5.1): a completion POST without any outstanding key
    //     trial must NOT trigger outbound s2s requests at all — verified by
    //     counting the stub's inbound requests before/after minting a trial.
    const mainEnvelope = await (await fetch(`${core}/idcert/server`)).json();
    let stubHits = 0;
    const stubReady = new Promise<void>((resolveStub) => {
      stubServer = createHttpServer((req, res) => {
        stubHits += 1;
        const url = req.url ?? "";
        if (url === "/.well-known/polyproto-core") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              api: `http://127.0.0.1:${stubPort}/.p2/core/`,
              oidc_discovery: `http://127.0.0.1:${stubPort}/.well-known/openid-configuration`,
            }),
          );
          return;
        }
        if (url === "/.p2/core/v1/idcert/server") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify(mainEnvelope));
          return;
        }
        res.writeHead(404);
        res.end();
      });
      stubServer!.listen(stubPort, "127.0.0.1", () => resolveStub());
    });
    await stubReady;
    const stubBefore = stubHits;
    const noTrialEvil = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: "a".repeat(128), fid: `eve@evil.test`, serialNumber: 1 }),
    });
    check(
      "POST /session/auth with NO outstanding key trial -> 403 and zero outbound requests (SSRF gate)",
      noTrialEvil.status === 403 && stubHits === stubBefore,
      `status=${noTrialEvil.status} stubHits=${stubHits - stubBefore}`,
    );
    // With a trial outstanding the fetch happens — and the DC mismatch is caught.
    await fetch(`${core}/session/auth`);
    const evilTrial = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: "a".repeat(128), fid: `eve@evil.test`, serialNumber: 1 }),
    });
    check(
      "foreign server cert with mismatching DC components is rejected (403, §5.2)",
      evilTrial.status === 403 && stubHits >= stubBefore + 2,
      `status=${evilTrial.status} stubHits=${stubHits - stubBefore}`,
    );

    // --- v0.6.0: s2s loopback dev gate (regression) --------------------------------
    // Without [s2s] allow_loopback (default OFF), a FID with a literal loopback
    // domain must not even reach the server: the client goes https:// to the
    // loopback host and fails to connect — zero HTTP requests to the stub.
    const loopbackBefore = stubHits;
    let gateError: unknown = null;
    const gatedClient = new FederationClient({ allowPlainHttp: false, allowLoopback: false, timeoutMs: 2000 });
    try {
      await gatedClient.getActorCerts(`eve@127.0.0.1:${stubPort}`);
    } catch (error) {
      gateError = error;
    }
    check(
      "loopback FID without s2s.allow_loopback: unreachable, zero outbound requests (SSRF gate)",
      gateError instanceof S2sError &&
        gateError.kind === "unreachable" &&
        stubHits === loopbackBefore,
      `error=${String(gateError)} hits=${stubHits - loopbackBefore}`,
    );
    // With the explicit dev knob the loopback origin IS reachable over http
    // (and then fails on content checks — the stub's cert DCs are wrong).
    const loopbackAllowed = new FederationClient({ allowPlainHttp: false, allowLoopback: true, timeoutMs: 2000 });
    let allowedError: unknown = null;
    try {
      await loopbackAllowed.getActorCerts(`eve@127.0.0.1:${stubPort}`);
    } catch (error) {
      allowedError = error;
    }
    check(
      "loopback FID with s2s.allow_loopback=true: requests happen, DC mismatch still rejected",
      allowedError instanceof S2sError &&
        allowedError.kind === "invalid" &&
        stubHits > loopbackBefore + 1,
      `error=${String(allowedError)} hits=${stubHits - loopbackBefore}`,
    );

    // --- v0.7.0: identity migration redirects (spec §12.2.1) ---------------------
    // helena@cacophony.test (source, HSAT + live ID-Cert sess-helena-1 whose
    // private key the smoke holds) redirects to helena@homea.test (foreign
    // target, FSAT via the §6.8 flow) — then to malte@cacophony.test (local
    // target, HSAT). Both confirmation orders, the 307s, the negatives, and
    // the §4.6 transparency of the local key trial are covered.
    const migHelenaFid = "helena@cacophony.test";
    const migTargetFid = `helena@${HOME_A}`;
    const migSerial = Number(BigInt(`0x${renewedCert.serialNumber}`).toString(10));

    // A) The source completes a LOCAL key trial over its live ID-Cert.
    const migChal = await fetch(`${core}/session/auth`);
    const migTrial = ((await migChal.json()) as { trial?: string }).trial!;
    const migSig = await crypto.subtle.sign("Ed25519", keys.privateKey, Buffer.from(migTrial, "utf8"));
    const migSigHex = Buffer.from(migSig).toString("hex");
    const migCompletion = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: migSigHex, fid: migHelenaFid, serialNumber: migSerial }),
    });
    const migCompletionJson = (await migCompletion.json()) as { trial?: string; expires?: string; fsat?: string };
    check(
      "local actor completes a key trial (POST /session/auth, §12.2.1 leg 1: no token minted)",
      migCompletion.status === 200 && migCompletionJson.trial === migTrial && migCompletionJson.fsat === undefined,
      `status=${migCompletion.status} body=${JSON.stringify(migCompletionJson).slice(0, 90)}`,
    );

    // B) POST /migration/redirect without a valid key-trial presentation.
    const migNoTrial = await fetch(`${core}/migration/redirect`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "text/plain" },
      body: migTargetFid,
    });
    check("redirect request without X-P2-core-keytrial -> 403 (HSAT alone is not enough)", migNoTrial.status === 403);
    const migForgedTrial = await fetch(`${core}/migration/redirect`, {
      method: "POST",
      headers: {
        ...auth,
        "Content-Type": "text/plain",
        "X-P2-core-keytrial": JSON.stringify([{ signature: "ab".repeat(64), fid: migHelenaFid, serialNumber: migSerial }]),
      },
      body: migTargetFid,
    });
    check("redirect request with a forged (unrecorded) key-trial completion -> 403", migForgedTrial.status === 403);

    // C) The genuine request: 202 while the target has not confirmed.
    const migKeyTrialHeader = JSON.stringify([{ signature: migSigHex, fid: migHelenaFid, serialNumber: migSerial }]);
    const migRequest = await fetch(`${core}/migration/redirect`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "text/plain", "X-P2-core-keytrial": migKeyTrialHeader },
      body: migTargetFid,
    });
    const migRequestJson = (await migRequest.json()) as { redirect?: { sourceConfirmed?: boolean; targetConfirmed?: boolean }; active?: boolean };
    check(
      "POST /migration/redirect with the recorded completion -> 202 (source confirmed, target pending)",
      migRequest.status === 202 &&
        migRequestJson.redirect?.sourceConfirmed === true &&
        migRequestJson.redirect?.targetConfirmed === false,
      `status=${migRequest.status} body=${JSON.stringify(migRequestJson).slice(0, 120)}`,
    );
    const migUnconfirmed = await fetch(`${core}/idcert/actor/${migHelenaFid}`);
    check(
      "one-sided redirect: GET /idcert/actor/source still 200 (no 307 until both sides confirm)",
      migUnconfirmed.status === 200,
      `status=${migUnconfirmed.status}`,
    );

    // D) The target confirms with a session at the SOURCE's server: an FSAT
    //    via the §6.8 flow for the foreign target.
    const migFsatChal = await fetch(`${core}/session/auth`);
    const migFsatTrial = ((await migFsatChal.json()) as { trial?: string }).trial!;
    const migFsatSig = await crypto.subtle.sign("Ed25519", csrA.keys.privateKey, Buffer.from(migFsatTrial, "utf8"));
    const migFsatResp = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: Buffer.from(migFsatSig).toString("hex"), fid: migTargetFid, serialNumber: Number(serialA) }),
    });
    const migFsat = ((await migFsatResp.json()) as { fsat?: string }).fsat!;
    check(
      "the foreign target proves itself at the source server (§6.8 challenge leg -> FSAT)",
      migFsatResp.status === 200 && typeof migFsat === "string",
      `status=${migFsatResp.status}`,
    );

    // E) A session of a DIFFERENT actor cannot confirm someone else's redirect.
    const migWrongExtern = await fetch(
      `${core}/redirect/extern?redirectSourceFid=${encodeURIComponent(migHelenaFid)}`,
      { method: "POST", headers: malteAuth },
    );
    check("extern confirmation from a non-target session -> 403", migWrongExtern.status === 403, `status=${migWrongExtern.status}`);

    // F) The target's own extern confirmation activates the redirect.
    const migExtern = await fetch(
      `${core}/redirect/extern?redirectSourceFid=${encodeURIComponent(migHelenaFid)}`,
      { method: "POST", headers: { Authorization: `Bearer ${migFsat}` } },
    );
    const migExternJson = (await migExtern.json()) as { active?: boolean };
    check(
      "POST /redirect/extern with the target's FSAT -> 200, redirect active",
      migExtern.status === 200 && migExternJson.active === true,
      `status=${migExtern.status}`,
    );

    // G) Active redirect: requests about the source answer 307 toward the
    //    target's home server — and the Location actually serves the certs.
    const migRedirected = await fetch(`${core}/idcert/actor/${migHelenaFid}`, { redirect: "manual" });
    const migLocation = migRedirected.headers.get("location") ?? "";
    const migFollowed = await fetch(migLocation);
    const migFollowedJson = (await migFollowed.json().catch(() => null)) as Array<{ idCertPem?: string }> | null;
    check(
      "active redirect: GET /idcert/actor/source -> 307 to the target's home server route",
      migRedirected.status === 307 &&
        migLocation === `${devBase}/.p2/core/v1/idcert/actor/${encodeURIComponent(migTargetFid)}`,
      `status=${migRedirected.status} location=${migLocation}`,
    );
    check(
      "following the 307 Location serves the target actor's ID-Certs (cross-instance)",
      migFollowed.status === 200 && (migFollowedJson?.length ?? 0) >= 1 && (migFollowedJson![0]!.idCertPem ?? "").startsWith("-----BEGIN CERTIFICATE-----"),
      `status=${migFollowed.status}`,
    );

    // H) The source removes the redirect; the actor route is back to 200.
    const migRemove = await fetch(`${core}/migration/redirect?removeActorFid=${encodeURIComponent(migTargetFid)}`, {
      method: "DELETE",
      headers: auth,
    });
    const migAfterRemove = await fetch(`${core}/idcert/actor/${migHelenaFid}`);
    check(
      "DELETE /migration/redirect (source) -> 204; actor route serves locally again",
      migRemove.status === 204 && migAfterRemove.status === 200,
      `remove=${migRemove.status} after=${migAfterRemove.status}`,
    );

    // I) The other order: the TARGET confirms first (202), the source's
    //    request then activates the redirect immediately (200).
    const migFsat2Chal = await fetch(`${core}/session/auth`);
    const migFsat2Trial = ((await migFsat2Chal.json()) as { trial?: string }).trial!;
    const migFsat2Sig = await crypto.subtle.sign("Ed25519", csrA.keys.privateKey, Buffer.from(migFsat2Trial, "utf8"));
    const migFsat2Resp = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: Buffer.from(migFsat2Sig).toString("hex"), fid: migTargetFid, serialNumber: Number(serialA) }),
    });
    const migFsat2 = ((await migFsat2Resp.json()) as { fsat?: string }).fsat!;
    const migExternFirst = await fetch(
      `${core}/redirect/extern?redirectSourceFid=${encodeURIComponent(migHelenaFid)}`,
      { method: "POST", headers: { Authorization: `Bearer ${migFsat2}` } },
    );
    check(
      "extern-first order: target confirms before the source -> 202 (source pending)",
      migExternFirst.status === 202,
      `status=${migExternFirst.status}`,
    );
    const migChal2 = await fetch(`${core}/session/auth`);
    const migTrial2 = ((await migChal2.json()) as { trial?: string }).trial!;
    const migSig2 = await crypto.subtle.sign("Ed25519", keys.privateKey, Buffer.from(migTrial2, "utf8"));
    const migSig2Hex = Buffer.from(migSig2).toString("hex");
    const migCompletion2 = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: migSig2Hex, fid: migHelenaFid, serialNumber: migSerial }),
    });
    const migRequest2 = await fetch(`${core}/migration/redirect`, {
      method: "POST",
      headers: {
        ...auth,
        "Content-Type": "text/plain",
        "X-P2-core-keytrial": JSON.stringify([{ signature: migSig2Hex, fid: migHelenaFid, serialNumber: migSerial }]),
      },
      body: migTargetFid,
    });
    const migRequest2Json = (await migRequest2.json()) as { active?: boolean };
    const migRedirected2 = await fetch(`${core}/idcert/actor/${migHelenaFid}`, { redirect: "manual" });
    check(
      "source request after the target's confirmation -> 200, redirect active immediately",
      migRequest2.status === 200 && migRequest2Json.active === true && migRedirected2.status === 307,
      `request=${migRequest2.status} redirected=${migRedirected2.status}`,
    );
    // The target withdraws; the redirect is gone.
    const migWithdraw = await fetch(
      `${core}/redirect/extern?redirectSourceFid=${encodeURIComponent(migHelenaFid)}`,
      { method: "DELETE", headers: { Authorization: `Bearer ${migFsat2}` } },
    );
    const migAfterWithdraw = await fetch(`${core}/idcert/actor/${migHelenaFid}`);
    check(
      "DELETE /redirect/extern (target withdraws) -> 200; no 307 afterwards",
      migWithdraw.status === 200 && migAfterWithdraw.status === 200,
      `withdraw=${migWithdraw.status} after=${migAfterWithdraw.status}`,
    );

    // J) A LOCAL target: malte already holds a live ID-Cert (sess-malte-1,
    //    issued earlier in this run); helena redirects to malte@cacophony.test
    //    and the extern leg uses malte's HSAT.
    const malteFid = "malte@cacophony.test";
    const migChal3 = await fetch(`${core}/session/auth`);
    const migTrial3 = ((await migChal3.json()) as { trial?: string }).trial!;
    const migSig3 = await crypto.subtle.sign("Ed25519", keys.privateKey, Buffer.from(migTrial3, "utf8"));
    const migSig3Hex = Buffer.from(migSig3).toString("hex");
    // Record the completion server-side FIRST — the X-P2-core-keytrial
    // presentation must reference a trial this server itself verified.
    const migCompletion3 = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: migSig3Hex, fid: migHelenaFid, serialNumber: migSerial }),
    });
    check(
      "third local key-trial completion for the local-target redirect (200)",
      migCompletion3.status === 200,
      `status=${migCompletion3.status}`,
    );
    const migLocalRequest = await fetch(`${core}/migration/redirect`, {
      method: "POST",
      headers: {
        ...auth,
        "Content-Type": "text/plain",
        "X-P2-core-keytrial": JSON.stringify([{ signature: migSig3Hex, fid: migHelenaFid, serialNumber: migSerial }]),
      },
      body: malteFid,
    });
    const migLocalExtern = await fetch(
      `${core}/redirect/extern?redirectSourceFid=${encodeURIComponent(migHelenaFid)}`,
      { method: "POST", headers: malteAuth },
    );
    const migLocalRedirected = await fetch(`${core}/idcert/actor/${migHelenaFid}`, { redirect: "manual" });
    const migLocalLocation = migLocalRedirected.headers.get("location") ?? "";
    check(
      "local target redirect: source request 202, target's HSAT confirms, actor route 307 to the local target",
      migLocalRequest.status === 202 &&
        migLocalExtern.status === 200 &&
        migLocalRedirected.status === 307 &&
        migLocalLocation === `${base}/.p2/core/v1/idcert/actor/${encodeURIComponent(malteFid)}`,
      `req=${migLocalRequest.status} extern=${migLocalExtern.status} redirect=${migLocalRedirected.status} loc=${migLocalLocation}`,
    );
    const migLocalCleanup = await fetch(`${core}/migration/redirect?removeActorFid=${encodeURIComponent(malteFid)}`, {
      method: "DELETE",
      headers: auth,
    });
    check("local target redirect removed by the source (204)", migLocalCleanup.status === 204, `status=${migLocalCleanup.status}`);

    // K) §4.6 transparency: the LOCAL completions are publicly verifiable
    //    after trial expiry, exactly like foreign ones.
    await sleep(SMOKE_KEYTRIAL_TTL * 1000 + 2500);
    const migRegistry = await fetch(`${core}/keytrial/${migHelenaFid}`);
    const migRegistryJson = (await migRegistry.json().catch(() => null)) as
      | Array<{ keyTrial?: { trial?: string }; keyTrialCompletion?: Array<{ fid?: string; serialNumber?: number; signature?: string }> }>
      | null;
    const migLocalCompletions = (migRegistryJson ?? []).flatMap((entry) => entry.keyTrialCompletion ?? []);
    check(
      "local key-trial completions enter the §4.6 transparency registry after expiry",
      migRegistry.status === 200 &&
        migLocalCompletions.some((completion) => completion.fid === migHelenaFid && completion.serialNumber === migSerial),
      `status=${migRegistry.status} completions=${migLocalCompletions.length}`,
    );

    // M) v0.7.1 regression: a recorded completion over a STALE serial must
    //    stop counting as proof once that serial is superseded by a renewal —
    //    the proof binds the key only while its certificate is the CURRENT
    //    live one (not invalidated, not expired).
    const migChalM = await fetch(`${core}/session/auth`);
    const migTrialM = ((await migChalM.json()) as { trial?: string }).trial!;
    const migSigM = Buffer.from(
      await crypto.subtle.sign("Ed25519", keys.privateKey, Buffer.from(migTrialM, "utf8")),
    ).toString("hex");
    const migCompletionM = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: migSigM, fid: migHelenaFid, serialNumber: migSerial }),
    });
    check(
      "stale-proof setup: local completion over the current cert serial (200)",
      migCompletionM.status === 200,
      `status=${migCompletionM.status}`,
    );
    // v0.7.2 regression: the renewal CSR may present the bound session id in
    // a DIFFERENT case (§3.2 comparisons are case-insensitive, and PUT /idcert
    // accepts that via sameSessionId). The supersession UPDATE in
    // ActorCertStore.invalidateLiveBySession must therefore match
    // case-insensitively too — otherwise the old cert stays live and two live
    // certificates share one (case-insensitive) session id.
    const migRenew2 = await fetch(`${core}/idcert`, {
      method: "PUT",
      headers: { ...auth, "Content-Type": "text/plain" },
      body: (await generateCsr("helena@cacophony.test", "SESS-HELENA-1", keys)).csrPem,
    });
    const migRenew2Json = (await migRenew2.json()) as { idCert?: string };
    check(
      "renewal with session id in another case is accepted (sameSessionId, 200)",
      migRenew2.status === 200 && typeof migRenew2Json.idCert === "string",
      `status=${migRenew2.status}`,
    );
    const migSerialCurrent = Number(
      BigInt(`0x${new X509Certificate(migRenew2Json.idCert!).serialNumber}`).toString(10),
    );
    check(
      "renewed cert carries the CSR's session id casing",
      new X509Certificate(migRenew2Json.idCert!).subject.includes("SESS-HELENA-1"),
      "subject missing SESS-HELENA-1",
    );
    const caseRenewCerts = await fetch(`${core}/idcert/actor/helena@cacophony.test`);
    const caseRenewJson = (await caseRenewCerts.json()) as Array<{ idCertPem?: string; invalidatedAt?: string }>;
    const liveForSession = caseRenewJson.filter(
      (entry) =>
        entry.invalidatedAt === undefined &&
        /sess-helena-1/i.test(new X509Certificate(entry.idCertPem!).subject),
    );
    const liveSerials = liveForSession.map((entry) =>
      BigInt(`0x${new X509Certificate(entry.idCertPem!).serialNumber}`).toString(10),
    );
    const renewedSerialDec = BigInt(`0x${new X509Certificate(migRenew2Json.idCert!).serialNumber}`).toString(10);
    check(
      "case-variant renewal supersedes the old cert: exactly ONE live cert for the renewed session id (§3.2)",
      caseRenewCerts.status === 200 &&
        liveForSession.length === 1 &&
        liveSerials[0] === renewedSerialDec,
      `live for session=${liveForSession.length} serials=${liveSerials.join(",")} renewed=${renewedSerialDec}`,
    );
    const migStaleProof = await fetch(`${core}/migration/redirect`, {
      method: "POST",
      headers: {
        ...auth,
        "Content-Type": "text/plain",
        "X-P2-core-keytrial": JSON.stringify([{ signature: migSigM, fid: migHelenaFid, serialNumber: migSerial }]),
      },
      body: malteFid,
    });
    check(
      "recorded completion over a SUPERSEDED serial -> 403 (proof must bind the live cert, v0.7.1)",
      migStaleProof.status === 403,
      `status=${migStaleProof.status} body=${JSON.stringify(await migStaleProof.json().catch(() => null)).slice(0, 90)}`,
    );
    // Sanity: the same key over the CURRENT serial still proves the redirect.
    const migChalM2 = await fetch(`${core}/session/auth`);
    const migTrialM2 = ((await migChalM2.json()) as { trial?: string }).trial!;
    const migSigM2 = Buffer.from(
      await crypto.subtle.sign("Ed25519", keys.privateKey, Buffer.from(migTrialM2, "utf8")),
    ).toString("hex");
    const migCompletionM2 = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: migSigM2, fid: migHelenaFid, serialNumber: migSerialCurrent }),
    });
    const migFreshProof = await fetch(`${core}/migration/redirect`, {
      method: "POST",
      headers: {
        ...auth,
        "Content-Type": "text/plain",
        "X-P2-core-keytrial": JSON.stringify([{ signature: migSigM2, fid: migHelenaFid, serialNumber: migSerialCurrent }]),
      },
      body: malteFid,
    });
    check(
      "completion over the CURRENT serial still proves the redirect (202)",
      migCompletionM2.status === 200 && migFreshProof.status === 202,
      `completion=${migCompletionM2.status} proof=${migFreshProof.status}`,
    );
    const migFreshCleanup = await fetch(`${core}/migration/redirect?removeActorFid=${encodeURIComponent(malteFid)}`, {
      method: "DELETE",
      headers: auth,
    });
    check("fresh-serial redirect cleaned up (204)", migFreshCleanup.status === 204, `status=${migFreshCleanup.status}`);

    // N) v0.7.1 regression: an EXPIRED certificate is not a live one. The
    //    ghost cert is genuinely expired (crafted with the real CA key,
    //    notBefore/notAfter in the past) and seeded straight into actor_certs.
    const ghostFid = "ghost@cacophony.test";
    const ghostKeys = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]))!;
    // v0.10.0: identity.json is an encrypted envelope on disk — the CA key is
    // recovered with the smoke passphrase for the ghost-cert crafting below.
    const identityPlain = readEncryptedJson(join(dataDir, "identity.json"), "identity.json", SMOKE_KEY_PASSPHRASE) as { privateKeyJwk: JsonWebKey };
    const caKey = await crypto.subtle.importKey("jwk", identityPlain.privateKeyJwk, { name: "Ed25519" }, true, ["sign"]);
    const GHOST_SERIAL = "7f3a9c01";
    const ghostCert = await x509.X509CertificateGenerator.create({
      serialNumber: GHOST_SERIAL,
      subject: new x509.Name([
        ...["cacophony", "test"].map((label) => ({ [OID_DC]: [{ ia5String: label }] })),
        { [OID_UID]: [ghostFid] },
        { [OID_CN]: ["ghost"] },
        { [OID_SESSION]: ["ghost-sess-1"] },
      ]),
      issuer: new x509.Name(["cacophony", "test"].map((label) => ({ [OID_DC]: [{ ia5String: label }] }))),
      publicKey: ghostKeys.publicKey,
      signingKey: caKey,
      notBefore: new Date(Date.now() - 2 * 86400 * 1000),
      notAfter: new Date(Date.now() - 1 * 86400 * 1000),
      extensions: [
        new x509.BasicConstraintsExtension(false, undefined, true),
        new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature, true),
      ],
    });
    const seedDb = new DatabaseSync(dbPath);
    seedDb
      .prepare("INSERT INTO actor_certs (fid, pem, serial, session_id, invalidated_at, created_at) VALUES (?, ?, ?, ?, NULL, ?)")
      .run(ghostFid, ghostCert.toString("pem"), GHOST_SERIAL, "ghost-sess-1", Math.floor(Date.now() / 1000));
    seedDb.close();
    // The expired cert must not complete a key trial (403) ...
    const ghostChal = await fetch(`${core}/session/auth`);
    const ghostTrial = ((await ghostChal.json()) as { trial?: string }).trial!;
    const ghostSig = Buffer.from(
      await crypto.subtle.sign("Ed25519", ghostKeys.privateKey, Buffer.from(ghostTrial, "utf8")),
    ).toString("hex");
    const ghostCompletion = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: ghostSig, fid: ghostFid, serialNumber: Number(BigInt(`0x${GHOST_SERIAL}`).toString(10)) }),
    });
    check(
      "EXPIRED ID-Cert cannot complete a local key trial (403, v0.7.1)",
      ghostCompletion.status === 403,
      `status=${ghostCompletion.status} body=${JSON.stringify(await ghostCompletion.json().catch(() => null)).slice(0, 90)}`,
    );
    // ... nor serve as a migration target on this server.
    const migGhostTarget = await fetch(`${core}/migration/redirect`, {
      method: "POST",
      headers: {
        ...auth,
        "Content-Type": "text/plain",
        "X-P2-core-keytrial": JSON.stringify([{ signature: migSigM2, fid: migHelenaFid, serialNumber: migSerialCurrent }]),
      },
      body: ghostFid,
    });
    check(
      "actor with only an EXPIRED cert cannot be a migration target (400, v0.7.1)",
      migGhostTarget.status === 400,
      `status=${migGhostTarget.status} body=${JSON.stringify(await migGhostTarget.json().catch(() => null)).slice(0, 90)}`,
    );
    const seedCleanup = new DatabaseSync(dbPath);
    seedCleanup.prepare("DELETE FROM actor_certs WHERE fid = ?").run(ghostFid);
    seedCleanup.close();

    // L) The redirect state is persisted in cacophony.db (empty again after
    //    the M/N cleanups — one row per source, removed with the redirect).
    const migDb = new DatabaseSync(dbPath, { readOnly: true });
    const migRedirectRows = migDb.prepare("SELECT source_fid, target_fid FROM redirects").all() as Array<{ source_fid: string; target_fid: string }>;
    migDb.close();
    check(
      "redirect records persist in cacophony.db and all test redirects were cleaned up",
      migRedirectRows.length === 0,
      JSON.stringify(migRedirectRows),
    );

    // --- M2: input-constrained device flow (spec §6.10) ------------------------
    const discoveryJson = await (await fetch(`${base}/.well-known/openid-configuration`)).json();
    check(
      "OIDC discovery advertises device_authorization_endpoint (§6.10)",
      String(discoveryJson["device_authorization_endpoint"]).endsWith("/.p2/core/v1/device/authorize"),
      String(discoveryJson["device_authorization_endpoint"]),
    );
    check(
      "capabilities list includes /device/authorize + /device/token",
      (coreCaps!.capabilities ?? []).includes("/device/authorize") &&
        (coreCaps!.capabilities ?? []).includes("/device/token"),
      (coreCaps!.capabilities ?? []).join(","),
    );

    const badDeviceClient = await fetch(`${core}/device/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_id: "no-such-client" }),
    });
    check("device/authorize with unknown client_id -> 401 invalid_client", badDeviceClient.status === 401, `status=${badDeviceClient.status}`);

    // Happy path: authorize -> poll pending -> approve as helena -> poll -> HSAT
    // -> the device continues with the §6.7 ID-Cert flow.
    const deviceStart = await fetch(`${core}/device/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_id: CLIENT_ID, client_hint: "smoke-tv" }),
    });
    const deviceGrant = await deviceStart.json() as Record<string, unknown>;
    check(
      "device/authorize: 200 with device_code, user_code, verification_uri, expires_in, interval",
      deviceStart.status === 200 &&
        typeof deviceGrant["device_code"] === "string" && (deviceGrant["device_code"] as string).length >= 32 &&
        typeof deviceGrant["user_code"] === "string" && /^[2-9A-HJKMNP-Z]{8}$/.test(deviceGrant["user_code"] as string) &&
        String(deviceGrant["verification_uri"]).endsWith("/device") &&
        deviceGrant["expires_in"] === SMOKE_DEVICE_TTL &&
        deviceGrant["interval"] === SMOKE_DEVICE_INTERVAL,
      JSON.stringify(deviceGrant).slice(0, 120),
    );

    const poll = (deviceCode: string) =>
      fetch(`${core}/device/token`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ device_code: deviceCode }),
      });

    // The device waits `interval` before its first poll: authorization_pending.
    await sleep(SMOKE_DEVICE_INTERVAL * 1000 + 300);
    const pendingPoll = await poll(deviceGrant["device_code"] as string);
    const pendingJson = await pendingPoll.json() as Record<string, unknown>;
    check("device/token first in-interval poll -> 400 authorization_pending", pendingPoll.status === 400 && pendingJson["error"] === "authorization_pending", `status=${pendingPoll.status}`);

    // The actor approves on the verification page (web session + CSRF).
    const devicePage = await jarFetch(jar, `${base}/device`);
    const deviceHtml = await devicePage.text();
    const deviceCsrf = hiddenValue(deviceHtml, "csrf");
    check("GET /device (verification_uri) renders the approval form + CSRF", devicePage.status === 200 && deviceCsrf.length > 0, `status=${devicePage.status}`);
    const approveRes = await jarFetch(jar, `${base}/device/approve`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        csrf: deviceCsrf,
        user_code: deviceGrant["user_code"] as string,
        decision: "approve",
      }).toString(),
    });
    const approveHtml = await approveRes.text();
    check("POST /device/approve (approve) -> 200 confirmation", approveRes.status === 200 && approveHtml.includes("Approved"), `status=${approveRes.status}`);

    await sleep(SMOKE_DEVICE_INTERVAL * 1000 + 300);
    const successPoll = await poll(deviceGrant["device_code"] as string);
    const successJson = await successPoll.json() as Record<string, Record<string, unknown> | unknown> & Record<string, unknown>;
    const successSession = successJson["session"] as Record<string, unknown> | undefined;
    check(
      "device/token after approval -> 200 { hsat, session } (pending §4.2.1)",
      successPoll.status === 200 &&
        typeof successJson["hsat"] === "string" &&
        successSession?.["sessionId"] === null &&
        successSession?.["initialIdCertIssued"] === false,
      `status=${successPoll.status}`,
    );
    const deviceHsat = successJson["hsat"] as string;

    const deviceSessions = await fetch(`${core}/sessions`, { headers: { Authorization: `Bearer ${deviceHsat}` } });
    check("the device HSAT is a working bearer token (GET /sessions)", deviceSessions.status === 200, `status=${deviceSessions.status}`);

    // §6.10 ends where §6.7 begins: the device requests its initial ID-Cert.
    const deviceCsr = await generateCsr("helena@cacophony.test", "sess-device-1");
    const deviceIdcert = await fetch(`${core}/idcert/generate`, {
      method: "POST",
      headers: { Authorization: `Bearer ${deviceHsat}`, "Content-Type": "text/plain" },
      body: deviceCsr.csrPem,
    });
    check("device continues with the §6.7 flow: initial ID-Cert issued (201)", deviceIdcert.status === 201, `status=${deviceIdcert.status}`);

    const reusePoll = await poll(deviceGrant["device_code"] as string);
    check("device_code is single-use: post-success poll -> 400 invalid_grant", reusePoll.status === 400, `status=${reusePoll.status}`);

    // Deny path.
    const denyGrant = await (await fetch(`${core}/device/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_id: CLIENT_ID }),
    })).json() as Record<string, unknown>;
    await sleep(SMOKE_DEVICE_INTERVAL * 1000 + 300);
    const denyPending = await poll(denyGrant["device_code"] as string);
    const denyApprove = await jarFetch(jar, `${base}/device/approve`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        csrf: deviceCsrf,
        user_code: denyGrant["user_code"] as string,
        decision: "deny",
      }).toString(),
    });
    const denyHtml = await denyApprove.text();
    check("POST /device/approve (deny) -> 200 denial page", denyApprove.status === 200 && denyHtml.includes("Denied"), `status=${denyApprove.status}`);
    await sleep(SMOKE_DEVICE_INTERVAL * 1000 + 300);
    const deniedPoll = await poll(denyGrant["device_code"] as string);
    const deniedJson = await deniedPoll.json() as Record<string, unknown>;
    check("device/token after denial -> 400 access_denied", deniedPoll.status === 400 && deniedJson["error"] === "access_denied", `status=${deniedPoll.status}`);
    check("(sanity) the denied grant was pending right before", denyPending.status === 400, `status=${denyPending.status}`);

    // Expiry path.
    const expireGrant = await (await fetch(`${core}/device/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_id: CLIENT_ID }),
    })).json() as Record<string, unknown>;
    await sleep(SMOKE_DEVICE_TTL * 1000 + 500);
    const expiredPoll = await poll(expireGrant["device_code"] as string);
    const expiredJson = await expiredPoll.json() as Record<string, unknown>;
    check("device/token after TTL -> 400 expired_token", expiredPoll.status === 400 && expiredJson["error"] === "expired_token", `status=${expiredPoll.status}`);

    // Unknown device_code.
    const ghostPoll = await poll("definitely-not-a-device-code");
    const ghostJson = await ghostPoll.json() as Record<string, unknown>;
    check("device/token with unknown device_code -> 400 invalid_grant", ghostPoll.status === 400 && ghostJson["error"] === "invalid_grant", `status=${ghostPoll.status}`);

    // slow_down: polling faster than `interval` raises the interval by 5 s
    // permanently (spec §6.10) — a separate grant, so the happy path above
    // is unaffected by the escalation.
    const slowGrant = await (await fetch(`${core}/device/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_id: CLIENT_ID }),
    })).json() as Record<string, unknown>;
    const earlyPoll = await poll(slowGrant["device_code"] as string);
    const earlyPollJson = await earlyPoll.json() as Record<string, unknown>;
    check("device/token polled too early -> 400 slow_down", earlyPoll.status === 400 && earlyPollJson["error"] === "slow_down", `status=${earlyPoll.status}`);
    await sleep((SMOKE_DEVICE_INTERVAL + 5) * 1000 + 300);
    const escalatedPoll = await poll(slowGrant["device_code"] as string);
    const escalatedJson = await escalatedPoll.json() as Record<string, unknown>;
    check("after slow_down (+5 s) an in-interval poll -> authorization_pending", escalatedPoll.status === 400 && escalatedJson["error"] === "authorization_pending", `status=${escalatedPoll.status}`);

    // The verification page requires a web session and CSRF.
    const anonDevice = await fetch(`${base}/device`, { redirect: "manual" });
    check("GET /device without a web session -> 302 to /login", anonDevice.status === 302 && (anonDevice.headers.get("location") ?? "").includes("/login?next="), `${anonDevice.status} ${anonDevice.headers.get("location")}`);

    // Regression (v0.5.1): the FULL anonymous browser path through /device —
    // safeNext() used to only accept /authorize targets, so the login form
    // silently replaced next=/device with /authorize and the user landed on
    // a bare /authorize (400) after signing in. It must be:
    // GET /device -> 302 /login?next=%2Fdevice -> POST /login -> 302 /device
    // -> 200 approval form.
    {
      const anonJar = new CookieJar();
      const hop1 = await jarFetch(anonJar, `${base}/device`);
      const hop1Loc = hop1.headers.get("location") ?? "";
      check(
        "anonymous /device redirects to /login?next=%2Fdevice (regression)",
        hop1.status === 302 && hop1Loc === "/login?next=%2Fdevice",
        `${hop1.status} ${hop1Loc}`,
      );
      const loginPage = await jarFetch(anonJar, `${base}${hop1Loc}`);
      const loginHtml = await loginPage.text();
      const anonNext = hiddenValue(loginHtml, "next");
      const anonCsrf = hiddenValue(loginHtml, "csrf");
      check(
        "login form carries next=/device (not rewritten to /authorize) + CSRF",
        loginPage.status === 200 && anonNext === "/device" && anonCsrf.length > 0,
        `next=${anonNext}`,
      );
      const anonLogin = await jarFetch(anonJar, `${base}/login`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          username: HELENA.username,
          password: HELENA.password,
          csrf: anonCsrf,
          next: anonNext,
        }).toString(),
      });
      const anonLoginLoc = anonLogin.headers.get("location") ?? "";
      check(
        "POST /login with next=/device -> 302 back to /device",
        anonLogin.status === 302 && anonLoginLoc === "/device",
        `${anonLogin.status} ${anonLoginLoc}`,
      );
      const backToDevice = await jarFetch(anonJar, `${base}/device`);
      const backHtml = await backToDevice.text();
      check(
        "after login the browser lands on the /device approval form (200)",
        backToDevice.status === 200 && backHtml.includes("Approve device login") && hiddenValue(backHtml, "csrf").length > 0,
        `status=${backToDevice.status}`,
      );
    }
    const anonApprove = await fetch(`${base}/device/approve`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ csrf: "x", user_code: "ZZZZ9999", decision: "approve" }).toString(),
    });
    check("POST /device/approve without a web session -> 401", anonApprove.status === 401, `status=${anonApprove.status}`);
    const badCsrfApprove = await jarFetch(jar, `${base}/device/approve`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ csrf: "wrong", user_code: "ZZZZ9999", decision: "approve" }).toString(),
    });
    check("POST /device/approve with a bad CSRF token -> 403", badCsrfApprove.status === 403, `status=${badCsrfApprove.status}`);

    // user_code brute-force throttle (spec §6.10: rate-limited against enumeration).
    let lastCodeStatus = 0;
    for (let i = 0; i < 11; i++) {
      const attempt = await jarFetch(jar, `${base}/device/approve`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ csrf: deviceCsrf, user_code: "QQQQ1111", decision: "approve" }).toString(),
      });
      lastCodeStatus = attempt.status;
    }
    check("11 wrong user_code attempts -> 429 (brute-force throttled)", lastCodeStatus === 429, `status=${lastCodeStatus}`);

    // --- logout (M1) -------------------------------------------------------------------------
    const logoutPage = await jarFetch(jar, `${base}/logout`);
    const logoutHtml = await logoutPage.text();
    const logoutCsrf = hiddenValue(logoutHtml, "csrf");
    const logout = await jarFetch(jar, `${base}/logout`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ csrf: logoutCsrf }).toString(),
    });
    const afterLogoutAuthorize = await jarFetch(jar, `${base}/authorize?response_type=code&client_id=${CLIENT_ID}&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&scope=openid&code_challenge=${pkcePair().challenge}&code_challenge_method=S256`);
    check(
      "logout ends the browser session (authorize redirects to /login again)",
      logout.status === 200 &&
        afterLogoutAuthorize.status === 302 &&
        (afterLogoutAuthorize.headers.get("location") ?? "").startsWith("/login?next="),
    );

    // --- session revocation (spec §6.4.1) ------------------------------------------------------
    const revokeResp = await fetch(`${core}/session`, { method: "DELETE", headers: auth });
    const afterRevoke = await fetch(`${core}/sessions`, { headers: auth });
    check("session revocation kills the token synchronously", revokeResp.status === 204 && afterRevoke.status === 401);

    // --- dev-login instance checks (flag ON, main is OFF) ---------------------------------------
    const devLogin = await fetch(`${devBase}/.p2/dev/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fid: `helena@${HOME_A}`, clientHint: "smoke-test" }),
    });
    const devLoginJson = (await devLogin.json()) as {
      hsat?: string;
      session?: { sessionId?: string | null; initialIdCertIssued?: boolean };
    };
    check(
      "dev login (flag on): token + pending session (sessionId null, allowance unused)",
      devLogin.status === 200 &&
        Boolean(devLoginJson.hsat) &&
        devLoginJson.session?.sessionId === null &&
        devLoginJson.session?.initialIdCertIssued === false,
      JSON.stringify(devLoginJson),
    );

    const foreignLogin = await fetch(`${devBase}/.p2/dev/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fid: "someone@other.example" }),
    });
    check("dev login rejects foreign FIDs", foreignLogin.status === 403);

    // Bootstrap admin on the dev instance (v0.6.0: users live in cacophony.db).
    const bootDb = new DatabaseSync(join(dataDir2, "cacophony.db"), { readOnly: true });
    const bootRows = bootDb.prepare("SELECT username, password FROM users LIMIT 1").all() as Array<{
      username: string;
      password: string | null;
    }>;
    bootDb.close();
    const boot = bootRows[0];
    const bootPassword = boot?.password ? (JSON.parse(boot.password) as { algo?: string; hash?: string }) : null;
    check(
      "bootstrap admin created on first boot (scrypt-hashed in cacophony.db, not plaintext)",
      boot?.username === "bootstrapadmin" &&
        bootPassword?.algo === "scrypt" &&
        (bootPassword?.hash ?? "").length === 128 &&
        bootPassword?.hash !== "bootstrap-pass-123",
      JSON.stringify(boot?.username),
    );

    // --- v0.11.0: §9.2 early revocation of ID-Certs (DELETE /idcert/{serial}) ——
    // Cacophony-defined route: the spec fixes the semantics (sensitive action;
    // current-session cert exempt; the linked session MUST die) but no path.
    // Two dedicated certificates on two dedicated sessions exercise both
    // halves, plus the negatives and the §9.6 cache envelope.
    const revFlowA = await runFlow(base, {
      jar,
      state: "v11-revoke-a",
      nonce: "v11-revoke-a-nonce",
      clientHint: "smoke-v11-a",
    });
    const revAuthA = { Authorization: `Bearer ${revFlowA.tokenJson["hsat"] as string}` };
    const revCsrA = await generateCsr("helena@cacophony.test", "sess-revoke-a");
    const revIssueA = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...revAuthA, "Content-Type": "text/plain" },
      body: revCsrA.csrPem,
    });
    const revCertA = new X509Certificate(((await revIssueA.json()) as { idCert?: string }).idCert!);
    const revSerialA = BigInt(`0x${revCertA.serialNumber}`).toString(10);
    // A second live session (no cert of its own yet) — the presenter for the
    // export/redirect gate checks below.
    const revFlowB = await runFlow(base, {
      jar,
      state: "v11-revoke-b",
      nonce: "v11-revoke-b-nonce",
      clientHint: "smoke-v11-b",
    });
    const revAuthB = { Authorization: `Bearer ${revFlowB.tokenJson["hsat"] as string}` };
    check(
      "v0.11.0 setup: fresh session issues the initial cert (sess-revoke-a)",
      revIssueA.status === 201 && revCertA.subject.includes("sess-revoke-a"),
      `status=${revIssueA.status}`,
    );

    // Timing-sensitive run (SMOKE_KEYTRIAL_TTL is short): record a §4.6
    // completion over the still-live cert, revoke it via the sign-out analog
    // (no proof, no flow in between), then prove the revoked cert moves
    // neither the §12.5 export gate nor the §12.2.1 redirect gate.
    const revChalA = await fetch(`${core}/session/auth`);
    const revTrialA = ((await revChalA.json()) as { trial?: string }).trial!;
    const revSigA = Buffer.from(
      await crypto.subtle.sign("Ed25519", revCsrA.keys.privateKey, Buffer.from(revTrialA, "utf8")),
    ).toString("hex");
    const revCompletionA = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: revSigA, fid: "helena@cacophony.test", serialNumber: Number(revSerialA) }),
    });
    check(
      "completion recorded over the certificate that is about to be revoked",
      revCompletionA.status === 200,
      `status=${revCompletionA.status}`,
    );

    const revDeleteA = await fetch(`${core}/idcert/${revSerialA}`, { method: "DELETE", headers: revAuthA });
    check(
      "§9.2: revoking the CURRENT session's cert needs no sensitive proof (204)",
      revDeleteA.status === 204,
      `status=${revDeleteA.status}`,
    );
    const revDeadA = await fetch(`${core}/sessions`, { headers: revAuthA });
    check(
      "revocation kills the linked session synchronously (401 on its HSAT)",
      revDeadA.status === 401,
      `status=${revDeadA.status}`,
    );
    const revExport = await fetch(`${core}/data`, {
      headers: {
        ...revAuthB,
        "X-P2-core-keytrial": JSON.stringify([{ signature: revSigA, fid: "helena@cacophony.test", serialNumber: Number(revSerialA) }]),
      },
    });
    const revRedirect = await fetch(`${core}/migration/redirect`, {
      method: "POST",
      headers: {
        ...revAuthB,
        "Content-Type": "text/plain",
        "X-P2-core-keytrial": JSON.stringify([{ signature: revSigA, fid: "helena@cacophony.test", serialNumber: Number(revSerialA) }]),
      },
      body: migTargetFid,
    });
    check(
      "a revoked cert passes neither the export gate nor the redirect gate (403)",
      revExport.status === 403 && revRedirect.status === 403,
      `export=${revExport.status} redirect=${revRedirect.status}`,
    );

    // A fresh trial over the revoked cert's key cannot even be RECORDED —
    // POST /session/auth requires a live, non-invalidated certificate.
    const revChalA2 = await fetch(`${core}/session/auth`);
    const revTrialA2 = ((await revChalA2.json()) as { trial?: string }).trial!;
    const revSigA2 = Buffer.from(
      await crypto.subtle.sign("Ed25519", revCsrA.keys.privateKey, Buffer.from(revTrialA2, "utf8")),
    ).toString("hex");
    const revCompletionA2 = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: revSigA2, fid: "helena@cacophony.test", serialNumber: Number(revSerialA) }),
    });
    check(
      "a key trial over the revoked cert cannot be recorded (403)",
      revCompletionA2.status === 403,
      `status=${revCompletionA2.status}`,
    );

    // The OTHER certificate of the actor: full §6.6 gate. Session B gets its
    // own cert; session C (no cert) tries to revoke it.
    const revCsrB = await generateCsr("helena@cacophony.test", "sess-revoke-b");
    const revIssueB = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...revAuthB, "Content-Type": "text/plain" },
      body: revCsrB.csrPem,
    });
    const revCertB = new X509Certificate(((await revIssueB.json()) as { idCert?: string }).idCert!);
    const revSerialB = BigInt(`0x${revCertB.serialNumber}`).toString(10);
    check(
      "v0.11.0 setup: second session issues its own cert (sess-revoke-b)",
      revIssueB.status === 201 && revCertB.subject.includes("sess-revoke-b"),
      `status=${revIssueB.status}`,
    );
    const revFlowC = await runFlow(base, {
      jar,
      state: "v11-revoke-c",
      nonce: "v11-revoke-c-nonce",
      clientHint: "smoke-v11-c",
    });
    const revAuthC = { Authorization: `Bearer ${revFlowC.tokenJson["hsat"] as string}` };

    const revNoProof = await fetch(`${core}/idcert/${revSerialB}`, { method: "DELETE", headers: revAuthC });
    const revNoProofJson = (await revNoProof.json()) as { type?: string; nonce?: string; max_auth_age?: number };
    check(
      "§9.2: revoking ANOTHER cert is a sensitive action — 401 challenge with nonce + max_auth_age",
      revNoProof.status === 401 &&
        revNoProofJson.type === "sensitive_action_required" &&
        typeof revNoProofJson.nonce === "string" &&
        revNoProofJson.nonce!.length >= 32 &&
        revNoProofJson.nonce!.length <= 64 &&
        /^[\x21-\x7e]+$/.test(revNoProofJson.nonce!) &&
        revNoProofJson.max_auth_age === SMOKE_MAX_AUTH_AGE,
      JSON.stringify(revNoProofJson).slice(0, 90),
    );
    const revGarbage = await fetch(`${core}/idcert/${revSerialB}`, {
      method: "DELETE",
      headers: { ...revAuthC, "X-P2-Sensitive-Solution": "not.a.jwt" },
    });
    check("revocation with a garbage sensitive proof -> 403", revGarbage.status === 403, `status=${revGarbage.status}`);

    const revChallenge = await fetch(`${core}/idcert/${revSerialB}`, { method: "DELETE", headers: revAuthC });
    const revNonce = ((await revChallenge.json()) as { nonce?: string }).nonce!;
    const revProof = await runFlow(base, {
      jar,
      scope: "openid",
      nonce: revNonce,
      state: "v11-revoke-proof",
      prompt: "login",
      maxAge: "0",
    });
    const revProofToken = revProof.idToken;
    const revSolved = await fetch(`${core}/idcert/${revSerialB}`, {
      method: "DELETE",
      headers: { ...revAuthC, "X-P2-Sensitive-Solution": revProofToken },
    });
    check(
      "revocation of another session's cert with a valid sensitive proof -> 204",
      revSolved.status === 204,
      `status=${revSolved.status}`,
    );
    const revDeadB = await fetch(`${core}/sessions`, { headers: revAuthB });
    check(
      "the revoked OTHER cert's session is dead too (401 on its HSAT)",
      revDeadB.status === 401,
      `status=${revDeadB.status}`,
    );

    // Idempotency: cert A was already revoked (its session died in the
    // sign-out analog) — revoking it AGAIN, still behind the sensitive gate,
    // is a clean 204, and the registry keeps exactly one invalidated_at.
    const revAgainChallenge = await fetch(`${core}/idcert/${revSerialA}`, { method: "DELETE", headers: revAuthC });
    const revAgainNonce = ((await revAgainChallenge.json()) as { nonce?: string }).nonce!;
    const revAgainProof = await runFlow(base, {
      jar,
      scope: "openid",
      nonce: revAgainNonce,
      state: "v11-revoke-again",
      prompt: "login",
      maxAge: "0",
    });
    const revAgain = await fetch(`${core}/idcert/${revSerialA}`, {
      method: "DELETE",
      headers: { ...revAuthC, "X-P2-Sensitive-Solution": revAgainProof.idToken },
    });
    check("repeat revocation is idempotent (204 again)", revAgain.status === 204, `status=${revAgain.status}`);

    // Negatives around addressing: unknown serial, the server's own serial,
    // another actor's serial, a foreign actor's token.
    const revUnknown = await fetch(`${core}/idcert/999999999999999999999`, { method: "DELETE", headers: revAuthC });
    check("revoking an unknown serial -> 404", revUnknown.status === 404, `status=${revUnknown.status}`);
    const revServerSerial = BigInt(`0x${serverCert.serialNumber}`).toString(10);
    const revServer = await fetch(`${core}/idcert/${revServerSerial}`, { method: "DELETE", headers: revAuthC });
    check(
      "the server ID-Cert cannot be revoked via this route (403, not 404)",
      revServer.status === 403,
      `status=${revServer.status}`,
    );
    const malteCerts = (await (await fetch(`${core}/idcert/actor/${malteFid}`)).json()) as Array<{
      idCertPem?: string;
      invalidatedAt?: string;
    }>;
    const malteLive = malteCerts.find((entry) => entry.invalidatedAt === undefined);
    const malteSerial = malteLive
      ? BigInt(`0x${new X509Certificate(malteLive.idCertPem!).serialNumber}`).toString(10)
      : "0";
    const revForeignSerial = await fetch(`${core}/idcert/${malteSerial}`, { method: "DELETE", headers: revAuthC });
    check(
      "revoking ANOTHER ACTOR's certificate is a plain 404 (indistinguishable from unknown)",
      revForeignSerial.status === 404,
      `status=${revForeignSerial.status} serial=${malteSerial}`,
    );
    const revFsat = await fetch(`${core}/idcert/${revSerialA}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${migFsat2}` },
    });
    check(
      "a foreign actor cannot revoke certificates here (403 — home server's job)",
      revFsat.status === 403,
      `status=${revFsat.status}`,
    );

    // GET /idcert/actor serves both revoked certificates with invalidatedAt,
    // and the cacheSignature covers the value (§9.6 revocation detection).
    const revActorCerts = (await (await fetch(`${core}/idcert/actor/helena@cacophony.test`)).json()) as Array<{
      idCertPem?: string;
      invalidatedAt?: string;
      cacheNotValidBefore?: string;
      cacheNotValidAfter?: string;
      cacheSignature?: string;
    }>;
    const revEntryA = revActorCerts.find((entry) => {
      try {
        return BigInt(`0x${new X509Certificate(entry.idCertPem!).serialNumber}`).toString(10) === revSerialA;
      } catch {
        return false;
      }
    });
    const revEntryB = revActorCerts.find((entry) => {
      try {
        return BigInt(`0x${new X509Certificate(entry.idCertPem!).serialNumber}`).toString(10) === revSerialB;
      } catch {
        return false;
      }
    });
    const revSigOk = (entry: (typeof revActorCerts)[number] | undefined): boolean => {
      if (!entry || entry.invalidatedAt === undefined) return false;
      const input = cacheSigInput(entry.idCertPem!, entry.cacheNotValidBefore!, entry.cacheNotValidAfter!, entry.invalidatedAt);
      try {
        return verifySignature(
          null,
          Buffer.from(input),
          serverCert.publicKey,
          Buffer.from(entry.cacheSignature!, "hex"),
        );
      } catch {
        return false;
      }
    };
    check(
      "GET /idcert/actor serves the revoked certs with invalidatedAt",
      Boolean(revEntryA?.invalidatedAt) && Boolean(revEntryB?.invalidatedAt),
      `A=${revEntryA?.invalidatedAt} B=${revEntryB?.invalidatedAt}`,
    );
    check(
      "cacheSignature covers invalidatedAt for both revoked certs (§9.6 revocation detection)",
      revSigOk(revEntryA) && revSigOk(revEntryB),
      `A=${revSigOk(revEntryA)} B=${revSigOk(revEntryB)}`,
    );

    // --- v0.7.1: registries persist across restarts; an active redirect to a
    //     dead home server answers 502 (not 500) -----------------------------
    // A FRESH helena HSAT for this block (the one used earlier in the run was
    // deliberately revoked in the §6.4.1 session-revocation section).
    const persFlow = await runFlow(base, {
      jar,
      state: "v071-persist",
      nonce: "v071-persist-nonce",
      clientHint: "smoke-persist",
    });
    const persAuth = { Authorization: `Bearer ${persFlow.tokenJson["hsat"] as string}` };
    // Establish an ACTIVE redirect toward homea while it is still running,
    // then record one more completion — the restart-survival artifact.
    const persChal = await fetch(`${core}/session/auth`);
    const persTrial = ((await persChal.json()) as { trial?: string }).trial!;
    const persSig = Buffer.from(
      await crypto.subtle.sign("Ed25519", keys.privateKey, Buffer.from(persTrial, "utf8")),
    ).toString("hex");
    const persCompletion = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: persSig, fid: migHelenaFid, serialNumber: migSerialCurrent }),
    });
    const persRequest = await fetch(`${core}/migration/redirect`, {
      method: "POST",
      headers: {
        ...persAuth,
        "Content-Type": "text/plain",
        "X-P2-core-keytrial": JSON.stringify([{ signature: persSig, fid: migHelenaFid, serialNumber: migSerialCurrent }]),
      },
      body: migTargetFid,
    });
    const persExtern = await fetch(
      `${core}/redirect/extern?redirectSourceFid=${encodeURIComponent(migHelenaFid)}`,
      { method: "POST", headers: { Authorization: `Bearer ${migFsat2}` } },
    );
    const pers307 = await fetch(`${core}/idcert/actor/${migHelenaFid}`, { redirect: "manual" });
    check(
      "active redirect toward homea re-established before the restart (307)",
      persCompletion.status === 200 && persRequest.status === 202 && persExtern.status === 200 && pers307.status === 307,
      `completion=${persCompletion.status} request=${persRequest.status} extern=${persExtern.status} redirect=${pers307.status}`,
    );

    const persChal2 = await fetch(`${core}/session/auth`);
    const persTrial2 = ((await persChal2.json()) as { trial?: string }).trial!;
    const persSig2 = Buffer.from(
      await crypto.subtle.sign("Ed25519", keys.privateKey, Buffer.from(persTrial2, "utf8")),
    ).toString("hex");
    const persCompletion2 = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: persSig2, fid: migHelenaFid, serialNumber: migSerialCurrent }),
    });
    check(
      "post-redirect key-trial completion recorded (restart artifact)",
      persCompletion2.status === 200,
      `status=${persCompletion2.status}`,
    );

    // The home-a instance goes down; the main instance restarts — in-memory
    // federation caches are empty, cacophony.db is now authoritative.
    killTree(child2);
    killTree(child);
    childRestarted = spawn("npx", ["tsx", "src/index.ts"], {
      cwd: join(import.meta.dirname, ".."),
      detached: true,
      env: {
        ...process.env,
        CACOPHONY_CONFIG: smokeToml,
        CACOPHONY_DATA: dataDir,
        CACOPHONY_PORT: String(port),
        CACOPHONY_DEVICE_SWEEP_INTERVAL_S: "1",
        CACOPHONY_DEVICE_GRACE_S: "2",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    childRestarted.stdout!.setEncoding("utf8");
    childRestarted.stderr!.setEncoding("utf8");
    await waitForServer(childRestarted);

    // Actor certificates survive the restart: the API serves exactly the rows
    // persisted in cacophony.db (pre-v0.7.1 this route 404ed after a restart).
    const persApiCerts = (await (await fetch(`${core}/idcert/actor/${malteFid}`)).json()) as Array<{ idCertPem?: string }>;
    const persDb = new DatabaseSync(dbPath, { readOnly: true });
    const persDbCerts = persDb.prepare("SELECT serial FROM actor_certs WHERE fid = ?").all(malteFid) as Array<{ serial: string }>;
    persDb.close();
    // node:crypto returns the serial as hex WITH a leading zero byte for
    // positive integers with the high bit set; the stored value has none —
    // compare as decimal integers instead of raw strings.
    const persApiSerials = persApiCerts.map((entry) =>
      BigInt(`0x${new X509Certificate(entry.idCertPem!).serialNumber}`).toString(10),
    );
    check(
      "actor ID-Certs survive the restart (API serves the persisted rows, v0.7.1)",
      Array.isArray(persApiCerts) && persApiCerts.length === persDbCerts.length && persDbCerts.every((row) => persApiSerials.includes(BigInt(`0x${row.serial}`).toString(10))),
      `api=${persApiSerials.length} db=${persDbCerts.length}`,
    );

    // Active redirect + dead target home server: the 307 route must resolve
    // the target's discovery — unreachable now, so 502 (pre-v0.7.1 this was a
    // 500 from the unguarded apiBaseFor).
    const persDead = await fetch(`${core}/idcert/actor/${migHelenaFid}`, { redirect: "manual" });
    check(
      "active redirect with an UNREACHABLE target home server -> 502, not 500 (v0.7.1)",
      persDead.status === 502,
      `status=${persDead.status} body=${JSON.stringify(await persDead.json().catch(() => null)).slice(0, 90)}`,
    );

    // The pre-restart recorded completion still proves the redirect — key
    // trials persist now (pre-v0.7.1 the trial map was wiped by the restart).
    // Local target: no network involved, so homea being down does not matter;
    // re-pointing the redirect also deactivates the homea one, so the actor
    // route falls through to the local certificates again.
    const persReproof = await fetch(`${core}/migration/redirect`, {
      method: "POST",
      headers: {
        ...persAuth,
        "Content-Type": "text/plain",
        "X-P2-core-keytrial": JSON.stringify([{ signature: persSig2, fid: migHelenaFid, serialNumber: migSerialCurrent }]),
      },
      body: malteFid,
    });
    const persFallthrough = await fetch(`${core}/idcert/actor/${migHelenaFid}`);
    check(
      "pre-restart key-trial completion still proves the redirect (202, v0.7.1)",
      persReproof.status === 202 && persFallthrough.status === 200,
      `reproof=${persReproof.status} fallthrough=${persFallthrough.status}`,
    );
    const persCleanup = await fetch(`${core}/migration/redirect?removeActorFid=${encodeURIComponent(malteFid)}`, {
      method: "DELETE",
      headers: persAuth,
    });
    check("post-restart redirect cleaned up (204)", persCleanup.status === 204, `status=${persCleanup.status}`);

    // --- v0.11.0: revocations survive the restart (§9.2 + §9.6) ---------------
    // The invalidated_at flips live in cacophony.db: after the restart the
    // registry still serves both revoked certificates with invalidatedAt, the
    // cacheSignature still covers the value, and a key trial over the revoked
    // certificate still cannot be recorded.
    const restartActorCerts = (await (await fetch(`${core}/idcert/actor/helena@cacophony.test`)).json()) as Array<{
      idCertPem?: string;
      invalidatedAt?: string;
      cacheNotValidBefore?: string;
      cacheNotValidAfter?: string;
      cacheSignature?: string;
    }>;
    const restartEntryA = restartActorCerts.find((entry) => {
      try {
        return BigInt(`0x${new X509Certificate(entry.idCertPem!).serialNumber}`).toString(10) === revSerialA;
      } catch {
        return false;
      }
    });
    const restartEntryB = restartActorCerts.find((entry) => {
      try {
        return BigInt(`0x${new X509Certificate(entry.idCertPem!).serialNumber}`).toString(10) === revSerialB;
      } catch {
        return false;
      }
    });
    check(
      "revocations survive the restart: invalidatedAt still served for both certs",
      Boolean(restartEntryA?.invalidatedAt) && Boolean(restartEntryB?.invalidatedAt),
      `A=${restartEntryA?.invalidatedAt} B=${restartEntryB?.invalidatedAt}`,
    );
    check(
      "post-restart cacheSignature still covers invalidatedAt (§9.6 detection, same server key)",
      revSigOk(restartEntryA) && revSigOk(restartEntryB),
      `A=${revSigOk(restartEntryA)} B=${revSigOk(restartEntryB)}`,
    );
    const restartChal = await fetch(`${core}/session/auth`);
    const restartTrial = ((await restartChal.json()) as { trial?: string }).trial!;
    const restartSig = Buffer.from(
      await crypto.subtle.sign("Ed25519", revCsrA.keys.privateKey, Buffer.from(restartTrial, "utf8")),
    ).toString("hex");
    const restartCompletion = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: restartSig, fid: "helena@cacophony.test", serialNumber: Number(revSerialA) }),
    });
    check(
      "after the restart a key trial over the revoked cert still cannot be recorded (403)",
      restartCompletion.status === 403,
      `status=${restartCompletion.status}`,
    );

    // --- v0.6.0: upstream external IdP mode (M2) -----------------------------------
    // A tiny RS256 OP stub + the upstream instance (confidential client):
    // /login redirects to the OP, the OP redirects back with a code, the code
    // exchange + ID-token verification establish the browser session and
    // auto-provision the account from (iss, sub) + preferred_username.
    const { publicKey: opPublicKey, privateKey: opPrivateKey } = generateKeyPairSync("rsa", {
      modulusLength: 2048,
    });
    const opJwk = opPublicKey.export({ format: "jwk" }) as Record<string, string>;
    const OP_KID = "smoke-op-rsa-1";
    const opCodes = new Map<string, { nonce: string; stale: number; alt: boolean }>();
    const b64url = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString("base64url");
    const opReady = new Promise<void>((resolveOp) => {
      opServer = createHttpServer((req, res) => {
        const url = new URL(req.url ?? "/", OP_BASE);
        if (url.pathname === "/.well-known/openid-configuration") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              issuer: OP_BASE,
              authorization_endpoint: `${OP_BASE}/op/authorize`,
              token_endpoint: `${OP_BASE}/op/token`,
              jwks_uri: `${OP_BASE}/jwks.json`,
            }),
          );
          return;
        }
        if (url.pathname === "/jwks.json") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ keys: [{ ...opJwk, kid: OP_KID, use: "sig", alg: "RS256" }] }));
          return;
        }
        if (url.pathname === "/op/authorize" && req.method === "GET") {
          const state = url.searchParams.get("state") ?? "";
          const redirect = url.searchParams.get("redirect_uri") ?? "";
          const nonce = url.searchParams.get("nonce") ?? "";
          // mangle_nonce: the issued ID token will carry the requested nonce,
          // but the server-side record is corrupted — replay at verification.
          const code = `op-code-${Math.random().toString(36).slice(2)}`;
          opCodes.set(code, {
            nonce: url.searchParams.has("mangle_nonce") ? `${nonce}X` : nonce,
            // stale_auth_time: simulate an OP-side SSO reuse — the ID token
            // carries an auth_age this many seconds in the past.
            stale: url.searchParams.has("stale_auth_time")
              ? Number(url.searchParams.get("stale_auth_time"))
              : 0,
            // alt_identity: a SECOND upstream identity whose
            // preferred_username collides with an already-provisioned one.
            alt: url.searchParams.has("alt_identity"),
          });
          const target = new URL(redirect);
          target.searchParams.set("code", code);
          target.searchParams.set("state", state);
          res.writeHead(302, { Location: target.toString() });
          res.end();
          return;
        }
        if (url.pathname === "/op/token" && req.method === "POST") {
          let body = "";
          req.on("data", (chunk: Buffer) => (body += chunk.toString()));
          req.on("end", () => {
            const form = new URLSearchParams(body);
            // Confidential client: Basic auth with percent-encoded components.
            const auth = req.headers["authorization"] ?? "";
            const expected = `Basic ${Buffer.from(
              `${encodeURIComponent(UPSTREAM_CLIENT_ID)}:${encodeURIComponent(UPSTREAM_CLIENT_SECRET)}`,
            ).toString("base64")}`;
            if (form.get("client_id") !== UPSTREAM_CLIENT_ID || auth !== expected) {
              res.writeHead(401, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ error: "invalid_client" }));
              return;
            }
            const code = form.get("code") ?? "";
            const entry = opCodes.get(code);
            opCodes.delete(code);
            if (!entry) {
              res.writeHead(400, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ error: "invalid_grant" }));
              return;
            }
            const opNow = Math.floor(Date.now() / 1000);
            const claims = {
              iss: OP_BASE,
              sub: entry.alt ? "upstream-sub-99" : "upstream-sub-42",
              aud: UPSTREAM_CLIENT_ID,
              exp: opNow + 300,
              iat: opNow,
              auth_time: opNow - (entry.stale ?? 0),
              nonce: entry.nonce,
              preferred_username: entry.alt ? "Upstreamelena" : "upstreamelena",
            };
            const signingInput = `${b64url({ alg: "RS256", typ: "JWT", kid: OP_KID })}.${b64url(claims)}`;
            const signature = createSign("sha256").update(signingInput).sign(opPrivateKey).toString("base64url");
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                access_token: "op-access-token",
                token_type: "Bearer",
                expires_in: 300,
                id_token: `${signingInput}.${signature}`,
              }),
            );
          });
          return;
        }
        res.writeHead(404);
        res.end();
      });
      opServer!.listen(opPort, "127.0.0.1", () => resolveOp());
    });
    await opReady;

    // a) /login redirects to the upstream OP authorize endpoint with the
    //    confidential client_id, PKCE S256, state and nonce — and binds the
    //    state to this browser via the HttpOnly double-submit cookie (v0.6.1
    //    login-CSRF fix).
    const upLogin = await fetch(`${upstreamBase}/login?next=${encodeURIComponent("/device")}`, {
      redirect: "manual",
    });
    const upAuthorizeUrl = upLogin.headers.get("location") ?? "";
    const upAuthorize = new URL(upAuthorizeUrl);
    const upLoginCookies = (upLogin.headers.getSetCookie?.() ?? []).map((cookie: string) => cookie.split(";")[0]!);
    const upStateCookie = upLoginCookies.find((cookie) => cookie.startsWith("cacophony_xstate=")) ?? "";
    check(
      "upstream mode: /login 302 to the OP authorize endpoint (PKCE S256, state, nonce)",
      upLogin.status === 302 &&
        upAuthorizeUrl.startsWith(`${OP_BASE}/op/authorize?`) &&
        upAuthorize.searchParams.get("client_id") === UPSTREAM_CLIENT_ID &&
        upAuthorize.searchParams.get("response_type") === "code" &&
        upAuthorize.searchParams.get("code_challenge_method") === "S256" &&
        (upAuthorize.searchParams.get("code_challenge") ?? "").length >= 43 &&
        (upAuthorize.searchParams.get("state") ?? "").length > 0 &&
        (upAuthorize.searchParams.get("nonce") ?? "").length > 0,
      `status=${upLogin.status}`,
    );
    const upLoginRawCookies = upLogin.headers.getSetCookie?.() ?? [];
    const upStateCookieRaw = upLoginRawCookies.find((cookie: string) => cookie.startsWith("cacophony_xstate=")) ?? "";
    check(
      "upstream mode: state is bound to the browser (HttpOnly double-submit cookie, callback-path scoped)",
      upStateCookie !== "" &&
        upStateCookieRaw.includes("HttpOnly") &&
        upStateCookieRaw.includes("Path=/callback/upstream") &&
        upStateCookieRaw.includes("SameSite=Lax") &&
        upStateCookie.slice("cacophony_xstate=".length) === upAuthorize.searchParams.get("state"),
      upStateCookieRaw,
    );

    // b) The OP issues a code back to /callback/upstream; the exchange (Basic
    //    auth + code_verifier) and RS256 ID-token verification establish the
    //    browser session; the actor lands on /device with a valid session.
    //    The callback is made WITH the state cookie (double-submit).
    const upOpResponse = await fetch(upAuthorizeUrl, { redirect: "manual" });
    const upCallbackUrl = upOpResponse.headers.get("location") ?? "";
    check("upstream OP redirects back with code+state", upOpResponse.status === 302 && upCallbackUrl.includes("/callback/upstream?code="), upCallbackUrl.slice(0, 90));
    const upCallback = await fetch(upCallbackUrl, {
      redirect: "manual",
      headers: { Cookie: upStateCookie },
    });
    const upCookies = (upCallback.headers.getSetCookie?.() ?? []).map((cookie: string) => cookie.split(";")[0]!);
    check(
      "callback/upstream verifies the RS256 ID token and establishes the web session (302 to next)",
      upCallback.status === 302 &&
        (upCallback.headers.get("location") ?? "").endsWith("/device") &&
        upCookies.some((cookie) => cookie.startsWith("cacophony_web=")),
      `status=${upCallback.status}`,
    );
    const upDevice = await fetch(`${upstreamBase}/device`, {
      headers: { Cookie: upCookies.join("; ") },
    });
    const upDeviceText = await upDevice.text();
    check("upstream login session reaches the §6.10 verification page", upDevice.status === 200 && upDeviceText.includes("user_code"), `status=${upDevice.status}`);

    // c) The embedded password login is disabled in upstream mode.
    const upPasswordLogin = await fetch(`${upstreamBase}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: "username=x&password=y",
    });
    check("upstream mode: POST /login (embedded password login) is rejected 400", upPasswordLogin.status === 400);

    // d) Unknown state (CSRF/replay on the callback) is refused — WITH a
    //    valid state cookie, so the refusal really comes from the state check.
    const upBogusLogin = await fetch(`${upstreamBase}/login`, { redirect: "manual" });
    const upBogusCookie = (upBogusLogin.headers.getSetCookie?.() ?? [])
      .map((cookie: string) => cookie.split(";")[0]!)
      .find((cookie: string) => cookie.startsWith("cacophony_xstate="));
    const upBogusState = await fetch(`${upstreamBase}/callback/upstream?code=xx&state=bogus`, {
      headers: { Cookie: upBogusCookie ?? "" },
    });
    check("upstream callback with unknown state -> 400", upBogusState.status === 400);

    // d2) v0.6.1 login-CSRF negative: the attacker's callback URL (code+state
    //     from THEIR browser/OP session) replayed in a victim browser that
    //     has no state cookie must be refused — no session is established.
    const upCsrfLogin = await fetch(`${upstreamBase}/login?next=${encodeURIComponent("/device")}`, {
      redirect: "manual",
    });
    const upCsrfAuthorizeUrl = upCsrfLogin.headers.get("location") ?? "";
    const upCsrfOp = await fetch(upCsrfAuthorizeUrl, { redirect: "manual" });
    const upCsrfCallbackUrl = upCsrfOp.headers.get("location") ?? "";
    const upCsrfCallback = await fetch(upCsrfCallbackUrl, { redirect: "manual" }); // NO cookie — victim
    const upCsrfText = await upCsrfCallback.text();
    check(
      "login CSRF: attacker's callback URL replayed without the browser's state cookie -> 400, no session",
      upCsrfCallback.status === 400 && upCsrfText.includes("not bound to this browser"),
      `status=${upCsrfCallback.status}`,
    );

    // e) A nonce mismatch (replayed/forged ID token) is refused (with the
    //    state cookie of that login, so the check reached is the nonce one).
    const upNonceLogin = await fetch(`${upstreamBase}/login?next=${encodeURIComponent("/device")}`, {
      redirect: "manual",
    });
    const upNonceCookie = (upNonceLogin.headers.getSetCookie?.() ?? [])
      .map((cookie: string) => cookie.split(";")[0]!)
      .find((cookie: string) => cookie.startsWith("cacophony_xstate="));
    const upNonceAuthorizeUrl = (upNonceLogin.headers.get("location") ?? "") + "&mangle_nonce=1";
    const upNonceOp = await fetch(upNonceAuthorizeUrl, { redirect: "manual" });
    const upNonceCallbackUrl = upNonceOp.headers.get("location") ?? "";
    const upNonceCallback = await fetch(upNonceCallbackUrl, {
      redirect: "manual",
      headers: { Cookie: upNonceCookie ?? "" },
    });
    check("upstream ID token with wrong nonce -> 400 (replay rejected)", upNonceCallback.status === 400, `status=${upNonceCallback.status}`);

    // f) The account was auto-provisioned from (iss, sub) + preferred_username.
    const upDb = new DatabaseSync(join(dataDir3, "cacophony.db"), { readOnly: true });
    const upUsers = upDb
      .prepare("SELECT username, password, upstream_iss, upstream_sub FROM users")
      .all() as Array<{ username: string; password: string | null; upstream_iss: string | null; upstream_sub: string | null }>;
    upDb.close();
    const upUser = upUsers[0];
    check(
      "upstream login auto-provisions the account (preferred_username localpart, iss+sub binding, no password)",
      upUser?.username === "upstreamelena" &&
        upUser?.password === null &&
        upUser?.upstream_iss === OP_BASE &&
        upUser?.upstream_sub === "upstream-sub-42",
      JSON.stringify(upUser ?? null),
    );

    // g) v0.6.1: prompt / max_age from a /authorize continuation are forwarded
    //    to the upstream OP (they used to be silently dropped, so a
    //    re-authentication requirement never reached the party able to fulfill it).
    const upPromptLogin = await fetch(
      `${upstreamBase}/login?next=${encodeURIComponent("/authorize?client_id=cacophony-web&prompt=login&max_age=5")}`,
      { redirect: "manual" },
    );
    const upPromptAuthorize = new URL(upPromptLogin.headers.get("location") ?? "");
    check(
      "upstream mode: prompt=login + max_age from the /authorize continuation are forwarded to the OP",
      upPromptLogin.status === 302 &&
        upPromptAuthorize.searchParams.get("prompt") === "login" &&
        upPromptAuthorize.searchParams.get("max_age") === "5",
      upPromptAuthorize.toString().slice(0, 140),
    );

    // h) v0.6.1: an OP-side SSO reuse (auth_time 3600 s old) must NOT mint
    //    local freshness. The existing session keeps the UPSTREAM auth_time
    //    (touchAuthTime with the OP value, not now) and the fresh-auth proof
    //    cookie is withheld.
    const upStaleLogin = await fetch(`${upstreamBase}/login?next=${encodeURIComponent("/device")}`, {
      redirect: "manual",
    });
    const upStaleCookies = (upStaleLogin.headers.getSetCookie?.() ?? []).map((cookie: string) => cookie.split(";")[0]!);
    const upStaleCookie = upStaleCookies.find((cookie) => cookie.startsWith("cacophony_xstate=")) ?? "";
    const upStaleAuthorizeUrl = `${upStaleLogin.headers.get("location") ?? ""}&stale_auth_time=3600`;
    const upStaleOp = await fetch(upStaleAuthorizeUrl, { redirect: "manual" });
    const upStaleCallbackUrl = upStaleOp.headers.get("location") ?? "";
    // The browser carries the session from the first upstream login (b).
    const upStaleCallback = await fetch(upStaleCallbackUrl, {
      redirect: "manual",
      headers: { Cookie: `${upStaleCookie}; ${upCookies.find((c) => c.startsWith("cacophony_web=")) ?? ""}` },
    });
    const upStaleSetCookies = upStaleCallback.headers.getSetCookie?.() ?? [];
    const smokeNow = Math.floor(Date.now() / 1000);
    const upDb2 = new DatabaseSync(join(dataDir3, "cacophony.db"), { readOnly: true });
    const upAuthTime = upDb2
      .prepare("SELECT auth_time FROM web_sessions WHERE user_id = (SELECT id FROM users WHERE username = 'upstreamelena')")
      .get() as { auth_time: number } | undefined;
    upDb2.close();
    check(
      "upstream SSO reuse: web_sessions.auth_time keeps the UPSTREAM auth_time (now-3600, not now)",
      upStaleCallback.status === 302 && upAuthTime !== undefined && smokeNow - upAuthTime.auth_time >= 3500,
      `status=${upStaleCallback.status} auth_time=${upAuthTime?.auth_time} now=${smokeNow}`,
    );
    check(
      "upstream SSO reuse: the prompt=login proof cookie (cacophony_xauth_ok) is withheld",
      !upStaleSetCookies.some((cookie) => cookie.startsWith("cacophony_xauth_ok=")),
      JSON.stringify(upStaleSetCookies.map((c) => c.split(";")[0])),
    );

    // i) v0.6.1: prompt=login must actually be honored by the OP — a stale
    //    upstream authentication while prompt=login was requested refuses the
    //    whole login (no session mutation, no proof cookie).
    const upRefuseLogin = await fetch(
      `${upstreamBase}/login?next=${encodeURIComponent("/authorize?client_id=cacophony-web&prompt=login")}`,
      { redirect: "manual" },
    );
    const upRefuseCookie = (upRefuseLogin.headers.getSetCookie?.() ?? [])
      .map((cookie: string) => cookie.split(";")[0]!)
      .find((cookie) => cookie.startsWith("cacophony_xstate=")) ?? "";
    const upRefuseAuthorizeUrl = `${upRefuseLogin.headers.get("location") ?? ""}&stale_auth_time=3600`;
    const upRefuseOp = await fetch(upRefuseAuthorizeUrl, { redirect: "manual" });
    const upRefuseCallbackUrl = upRefuseOp.headers.get("location") ?? "";
    const upRefuseCallback = await fetch(upRefuseCallbackUrl, {
      redirect: "manual",
      headers: { Cookie: upRefuseCookie },
    });
    const upRefuseText = await upRefuseCallback.text();
    check(
      "upstream mode: prompt=login + stale OP auth_time -> login refused (400), no session minted",
      upRefuseCallback.status === 400 && upRefuseText.includes("did not re-authenticate"),
      `status=${upRefuseCallback.status}`,
    );

    // j) v0.6.1: a second identity whose preferred_username is already taken
    //    falls back to the deterministic up-<hash> localpart instead of 403ing
    //    the very first login with no recourse.
    const upFallbackLogin = await fetch(`${upstreamBase}/login?next=${encodeURIComponent("/device")}`, {
      redirect: "manual",
    });
    const upFallbackCookie = (upFallbackLogin.headers.getSetCookie?.() ?? [])
      .map((cookie: string) => cookie.split(";")[0]!)
      .find((cookie: string) => cookie.startsWith("cacophony_xstate=")) ?? "";
    const upFallbackAuthorizeUrl = `${upFallbackLogin.headers.get("location") ?? ""}&alt_identity=1`;
    const upFallbackOp = await fetch(upFallbackAuthorizeUrl, { redirect: "manual" });
    const upFallbackCallback = await fetch(upFallbackOp.headers.get("location") ?? "", {
      redirect: "manual",
      headers: { Cookie: upFallbackCookie },
    });
    const upFallbackDb = new DatabaseSync(join(dataDir3, "cacophony.db"), { readOnly: true });
    const upFallbackUser = upFallbackDb
      .prepare("SELECT username, upstream_sub FROM users WHERE upstream_sub = 'upstream-sub-99'")
      .get() as { username: string; upstream_sub: string } | undefined;
    upFallbackDb.close();
    check(
      "upstream auto-provision: taken preferred_username falls back to the up-<hash> localpart (no 403)",
      upFallbackCallback.status === 302 &&
        upFallbackUser !== undefined &&
        /^up-[0-9a-f]{12}$/.test(upFallbackUser.username),
      `status=${upFallbackCallback.status} user=${JSON.stringify(upFallbackUser ?? null)}`,
    );

    // j2) v0.6.2: the max_age leeway applies at the upstream callback too —
    //     a login whose OP auth_time is ONE second in the past (auth_time is
    //     second-granular) must complete even when the /authorize continuation
    //     demanded max_age=0: v0.6.1 400ed it for crossing the second boundary.
    const upLeewayLogin = await fetch(
      `${upstreamBase}/login?next=${encodeURIComponent(
        `/authorize?response_type=code&client_id=cacophony-web&redirect_uri=${encodeURIComponent("http://127.0.0.1/callback")}&scope=openid&code_challenge=${pkcePair().challenge}&code_challenge_method=S256&prompt=login&max_age=0&state=up-leeway`,
      )}`,
      { redirect: "manual" },
    );
    const upLeewayCookie = (upLeewayLogin.headers.getSetCookie?.() ?? [])
      .map((cookie: string) => cookie.split(";")[0]!)
      .find((cookie) => cookie.startsWith("cacophony_xstate=")) ?? "";
    const upLeewayOp = await fetch(`${upLeewayLogin.headers.get("location") ?? ""}&stale_auth_time=1`, {
      redirect: "manual",
    });
    const upLeewayCallback = await fetch(upLeewayOp.headers.get("location") ?? "", {
      redirect: "manual",
      headers: { Cookie: upLeewayCookie },
    });
    const upLeewayCookies = (upLeewayCallback.headers.getSetCookie?.() ?? []).map((cookie: string) => cookie.split(";")[0]!);
    const upLeewayNextLoc = upLeewayCallback.headers.get("location") ?? "";
    check(
      "upstream mode: callback with auth_time=now-1 + max_age=0 continuation completes (no 400)",
      upLeewayCallback.status === 302 && upLeewayNextLoc.startsWith("/authorize?"),
      `status=${upLeewayCallback.status}`,
    );
    // Follow the continuation with the session + proof cookies: the
    // one-second-old auth satisfies prompt=login & max_age=0 (consent page,
    // never a /login bounce).
    const upLeewayCont = await fetch(`${upstreamBase}${upLeewayNextLoc}`, {
      redirect: "manual",
      headers: { Cookie: upLeewayCookies.join("; ") },
    });
    check(
      "upstream mode: 1 s-old auth satisfies prompt=login&max_age=0 at /authorize (consent, not /login)",
      upLeewayCont.status === 200 ||
        (upLeewayCont.status === 302 && (upLeewayCont.headers.get("location") ?? "").startsWith("http://127.0.0.1/callback")),
      `status=${upLeewayCont.status} loc=${(upLeewayCont.headers.get("location") ?? "").slice(0, 70)}`,
    );

    // k) v0.6.1: the `account bind-upstream` CLI makes provision="existing"
    //    operable — it creates (or binds) the account offline; re-binding the
    //    same identity elsewhere is refused.
    const bindCliEnv = {
      ...child3Env,
      CACOPHONY_DATA: dataDir3,
      CACOPHONY_PORT: String(port3),
      CACOPHONY_DOMAIN: "upstream.test",
      CACOPHONY_UPSTREAM_IDP_ISSUER: OP_BASE,
      CACOPHONY_UPSTREAM_IDP_CLIENT_ID: UPSTREAM_CLIENT_ID,
      CACOPHONY_UPSTREAM_IDP_CLIENT_SECRET: UPSTREAM_CLIENT_SECRET,
    };
    const bindCli = spawnSync("npx", ["tsx", "src/index.ts", "account", "bind-upstream", "clara", OP_BASE, "upstream-sub-777"], {
      cwd: join(import.meta.dirname, ".."),
      env: bindCliEnv,
      encoding: "utf8",
      timeout: 60000,
    });
    check(
      "CLI: account bind-upstream creates the upstream-bound account (exit 0)",
      bindCli.status === 0 && (bindCli.stdout ?? "").includes("is now bound"),
      `exit=${bindCli.status} out=${(bindCli.stdout ?? "").trim().slice(0, 120)} err=${(bindCli.stderr ?? "").trim().slice(0, 200)}`,
    );
    const bindDupCli = spawnSync("npx", ["tsx", "src/index.ts", "account", "bind-upstream", "elsewhere", OP_BASE, "upstream-sub-777"], {
      cwd: join(import.meta.dirname, ".."),
      env: bindCliEnv,
      encoding: "utf8",
      timeout: 60000,
    });
    const bindCliDb = new DatabaseSync(join(dataDir3, "cacophony.db"), { readOnly: true });
    const bindCliUser = bindCliDb
      .prepare("SELECT username, password, upstream_iss, upstream_sub FROM users WHERE username = 'clara'")
      .get() as { username: string; password: string | null; upstream_iss: string | null; upstream_sub: string | null } | undefined;
    bindCliDb.close();
    check(
      "CLI: the binding lands in users (password-less) and a duplicate bind is refused (exit 1)",
      bindCliUser?.password === null &&
        bindCliUser?.upstream_iss === OP_BASE &&
        bindCliUser?.upstream_sub === "upstream-sub-777" &&
        bindDupCli.status === 1,
      `exit=${bindDupCli.status} err=${(bindDupCli.stderr ?? "").trim().slice(0, 160)}`,
    );

    // l) v0.8.1: a re-registration created by the `account bind-upstream`
    //    CLI must purge a stale §12.2.1 redirect + deleted-account marker
    //    immediately at account creation. v0.8.0 wired the onUserCreated
    //    purge only in index.ts, so a CLI-provisioned FID kept the deleted
    //    predecessor's 308 alive until its first ID-Cert issuance. Same
    //    simulation as the route-level re-registration test below: plant the
    //    trap (confirmed redirect + deleted marker) directly in the upstream
    //    instance's db, then create the account via the CLI.
    const purgeFid = "dorian@upstream.test";
    const purgeNow = Math.floor(Date.now() / 1000);
    const trapDb = new DatabaseSync(join(dataDir3, "cacophony.db"));
    trapDb
      .prepare(
        `INSERT INTO redirects (source_fid, target_fid, source_confirmed, target_confirmed, created_at, updated_at)
         VALUES (?, ?, 1, 1, ?, ?)`,
      )
      .run(purgeFid, "somewhere-else@upstream.test", purgeNow, purgeNow);
    trapDb.prepare("INSERT INTO deleted_accounts (fid, deleted_at) VALUES (?, ?)").run(purgeFid, purgeNow);
    trapDb.close();
    const preBind308 = await fetch(`${upstreamBase}/.p2/core/v1/idcert/actor/${purgeFid}`, { redirect: "manual" });
    check(
      "CLI re-registration trap set: planted deleted-source redirect answers 308 (§12.2)",
      preBind308.status === 308,
      `status=${preBind308.status}`,
    );
    const purgeCli = spawnSync(
      "npx",
      ["tsx", "src/index.ts", "account", "bind-upstream", "dorian", OP_BASE, "upstream-sub-888"],
      {
        cwd: join(import.meta.dirname, ".."),
        env: bindCliEnv,
        encoding: "utf8",
        timeout: 60000,
      },
    );
    check(
      "CLI: bind-upstream on a deleted FID purges stale redirect + marker at creation (exit 0, purge logged)",
      purgeCli.status === 0 && (purgeCli.stdout ?? "").includes("stale redirect + deleted marker purged"),
      `exit=${purgeCli.status} out=${(purgeCli.stdout ?? "").trim().slice(0, 160)} err=${(purgeCli.stderr ?? "").trim().slice(0, 200)}`,
    );
    const postBind = await fetch(`${upstreamBase}/.p2/core/v1/idcert/actor/${purgeFid}`, { redirect: "manual" });
    const postBindDb = new DatabaseSync(join(dataDir3, "cacophony.db"), { readOnly: true });
    const postRedirect = postBindDb.prepare("SELECT source_fid FROM redirects WHERE source_fid = ?").get(purgeFid);
    const postMarker = postBindDb.prepare("SELECT fid FROM deleted_accounts WHERE fid = ?").get(purgeFid);
    postBindDb.close();
    check(
      "CLI-provisioned re-registration starts clean: no 308, no redirect row, no marker (before any ID-Cert)",
      postBind.status === 404 && postRedirect === undefined && postMarker === undefined,
      `status=${postBind.status} redirect=${postRedirect !== undefined} marker=${postMarker !== undefined}`,
    );

    // --- v0.6.0: periodic device-grant sweeper ---------------------------------------
    // A pending grant that expires with NO further /device/authorize traffic
    // must still disappear: the 1 s timer (CACOPHONY_DEVICE_SWEEP_INTERVAL_S=1)
    // drops it once the 2 s retention grace (CACOPHONY_DEVICE_GRACE_S=2) passes,
    // so a later poll answers invalid_grant, not expired_token.
    const sweepAuthorize = await fetch(`${core}/device/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_id: CLIENT_ID }),
    });
    const sweepGrant = (await sweepAuthorize.json()) as { device_code?: string; user_code?: string };
    check("sweeper setup: device grant created", sweepAuthorize.status === 200 && typeof sweepGrant.device_code === "string");
    await sleep(SMOKE_DEVICE_TTL * 1000 + 5500);
    const sweepPoll = await fetch(`${core}/device/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ device_code: sweepGrant.device_code }),
    });
    const sweepPollJson = (await sweepPoll.json().catch(() => ({}))) as { error?: string };
    check(
      "periodic sweeper dropped the expired grant with no further traffic (invalid_grant, not expired_token)",
      sweepPoll.status === 400 && sweepPollJson.error === "invalid_grant",
      `status=${sweepPoll.status} error=${sweepPollJson.error}`,
    );

    // --- v0.8.0: account deletion (spec §12.2) -----------------------------------------
    // A dedicated actor runs the whole deletion lifecycle: login, initial
    // ID-Cert, RawR resource, dual-confirmed §12.2.1 redirects (as source AND
    // as target), then DELETE /account with the §6.6 sensitive proof. After
    // deletion: sessions dead, the surviving source redirect answers 308
    // (server's prose-allowed choice), target-side redirects are removed,
    // resources are gone — and a re-registered FID starts clean.
    const wandererFid = `${WANDERER.username}@cacophony.test`;
    const jarW = new CookieJar();
    const flowW = await runFlow(base, {
      jar: jarW,
      username: WANDERER.username,
      password: WANDERER.password,
      state: "delete-wanderer",
      clientHint: "smoke-delete",
    });
    const hsatW = flowW.tokenJson["hsat"] as string;
    const authW = { Authorization: `Bearer ${hsatW}` };
    check(
      "deletion setup: wanderer login mints an HSAT",
      typeof hsatW === "string" && hsatW.length > 0,
      `len=${(hsatW ?? "").length}`,
    );
    const wandererCsr = await generateCsr(wandererFid, "sess-wanderer-1");
    const issueW = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...authW, "Content-Type": "text/plain" },
      body: wandererCsr.csrPem,
    });
    const issueWJson = (await issueW.json()) as { idCert?: string; error?: string };
    const wandererSerial = Number(
      BigInt(`0x${new X509Certificate(issueWJson.idCert ?? "-----BEGIN CERTIFICATE-----FAKE-----END CERTIFICATE-----").serialNumber}`).toString(10),
    );
    check("deletion setup: wanderer initial ID-Cert issued (201)", issueW.status === 201, issueWJson.error);

    const accessPubO = encodeURIComponent(JSON.stringify({ private: false, public: true }));
    const uploadW = await fetch(`${core}/resource/wanderer-note.txt?resourceAccessProperties=${accessPubO}`, {
      method: "POST",
      headers: { ...authW, "Content-Type": "text/plain" },
      body: "wanderer's precious note",
    });
    check("deletion setup: wanderer RawR resource uploaded (204)", uploadW.status === 204, `status=${uploadW.status}`);

    // Redirect #1: wanderer (SOURCE) -> helena, dual confirmation.
    const chalO1 = await fetch(`${core}/session/auth`);
    const trialO1 = ((await chalO1.json()) as { trial?: string }).trial!;
    const sigO1 = Buffer.from(
      await crypto.subtle.sign("Ed25519", wandererCsr.keys.privateKey, Buffer.from(trialO1, "utf8")),
    ).toString("hex");
    const completionO1 = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: sigO1, fid: wandererFid, serialNumber: wandererSerial }),
    });
    const srcO1 = await fetch(`${core}/migration/redirect`, {
      method: "POST",
      headers: {
        ...authW,
        "Content-Type": "text/plain",
        "X-P2-core-keytrial": JSON.stringify([{ signature: sigO1, fid: wandererFid, serialNumber: wandererSerial }]),
      },
      body: migHelenaFid,
    });
    const tgtO1 = await fetch(`${core}/redirect/extern?redirectSourceFid=${encodeURIComponent(wandererFid)}`, {
      method: "POST",
      headers: persAuth,
    });
    const redirW307 = await fetch(`${core}/idcert/actor/${wandererFid}`, { redirect: "manual" });
    check(
      "deletion setup: dual-confirmed redirect answers 307 while the account is alive",
      completionO1.status === 200 && srcO1.status === 202 && (tgtO1.status === 200 || tgtO1.status === 202) && redirW307.status === 307,
      `completion=${completionO1.status} src=${srcO1.status} tgt=${tgtO1.status} redir=${redirW307.status}`,
    );

    // Redirect #2: helena (SOURCE) -> wanderer — wanderer is the TARGET here;
    // the deletion must drop this record ("Redirection targets MUST be valid
    // actors").
    const chalO2 = await fetch(`${core}/session/auth`);
    const trialO2 = ((await chalO2.json()) as { trial?: string }).trial!;
    const sigO2 = Buffer.from(
      await crypto.subtle.sign("Ed25519", keys.privateKey, Buffer.from(trialO2, "utf8")),
    ).toString("hex");
    const completionO2 = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: sigO2, fid: migHelenaFid, serialNumber: migSerialCurrent }),
    });
    const srcO2 = await fetch(`${core}/migration/redirect`, {
      method: "POST",
      headers: {
        ...persAuth,
        "Content-Type": "text/plain",
        "X-P2-core-keytrial": JSON.stringify([{ signature: sigO2, fid: migHelenaFid, serialNumber: migSerialCurrent }]),
      },
      body: wandererFid,
    });
    const tgtO2 = await fetch(`${core}/redirect/extern?redirectSourceFid=${encodeURIComponent(migHelenaFid)}`, {
      method: "POST",
      headers: authW,
    });
    const redirH307 = await fetch(`${core}/idcert/actor/${migHelenaFid}`, { redirect: "manual" });
    check(
      "deletion setup: redirect where wanderer is the TARGET is active (helena -> 307)",
      completionO2.status === 200 && srcO2.status === 202 && (tgtO2.status === 200 || tgtO2.status === 202) && redirH307.status === 307,
      `completion=${completionO2.status} src=${srcO2.status} tgt=${tgtO2.status} redir=${redirH307.status}`,
    );

    // DELETE /account: always a sensitive action (§6.6).
    const delChallenge = await fetch(`${core}/account`, { method: "DELETE", headers: authW });
    const delChallengeJson = (await delChallenge.json()) as {
      type?: string;
      nonce?: string;
      max_auth_age?: number;
    };
    check(
      "DELETE /account without proof -> 401 sensitive_action_required with nonce (§6.6)",
      delChallenge.status === 401 &&
        delChallengeJson.type === "sensitive_action_required" &&
        typeof delChallengeJson.nonce === "string" &&
        delChallengeJson.nonce.length >= 32 &&
        delChallengeJson.nonce.length <= 64 &&
        delChallengeJson.max_auth_age === SMOKE_MAX_AUTH_AGE,
      `status=${delChallenge.status} nonce=${delChallengeJson.nonce?.length}`,
    );
    const delGarbage = await fetch(`${core}/account`, {
      method: "DELETE",
      headers: { ...authW, "X-P2-Sensitive-Solution": "not.a.jwt" },
    });
    check("DELETE /account with malformed proof -> 403 (§6.6.3)", delGarbage.status === 403, `status=${delGarbage.status}`);
    const delProof = await runFlow(base, {
      jar: new CookieJar(),
      username: WANDERER.username,
      password: WANDERER.password,
      state: "delete-proof",
      nonce: delChallengeJson.nonce!,
      prompt: "login",
      maxAge: "0",
    });
    const delFinal = await fetch(`${core}/account`, {
      method: "DELETE",
      headers: { ...authW, "X-P2-Sensitive-Solution": delProof.idToken },
    });
    check(
      "DELETE /account with valid re-auth proof -> 204, account gone",
      delFinal.status === 204,
      `status=${delFinal.status} body=${JSON.stringify(await delFinal.json().catch(() => null)).slice(0, 90)}`,
    );

    const deadHsat = await fetch(`${core}/sessions`, { headers: authW });
    check("after deletion: every HSAT of the actor is revoked (401)", deadHsat.status === 401, `status=${deadHsat.status}`);

    const redirW308 = await fetch(`${core}/idcert/actor/${wandererFid}`, { redirect: "manual" });
    check(
      "surviving SOURCE redirect answers 308 after deletion (§12.2, server's choice)",
      redirW308.status === 308,
      `status=${redirW308.status}`,
    );
    const locW = redirW308.headers.get("location") ?? "";
    const followedW = await fetch(locW).catch(() => null);
    check(
      "308 Location serves the target actor's certificates on the target's route",
      followedW !== null && followedW.status === 200 && locW.includes("idcert/actor/helena"),
      `loc=${locW} status=${followedW?.status}`,
    );

    const helenaAfter = await fetch(`${core}/idcert/actor/${migHelenaFid}`, { redirect: "manual" });
    check(
      "redirects where the deleted actor was the TARGET are removed (helena back to 200)",
      helenaAfter.status === 200,
      `status=${helenaAfter.status}`,
    );

    const resGone = await fetch(`${core}/resource/wanderer-note.txt`);
    check(
      "RawR resources of the deleted actor are gone (ambiguous 404)",
      resGone.status === 404,
      `status=${resGone.status}`,
    );

    const authPageW = await jarFetch(
      jarW,
      `${base}/authorize?${new URLSearchParams({
        response_type: "code",
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: "openid",
        code_challenge: pkcePair().challenge,
        code_challenge_method: "S256",
      }).toString()}`,
    );
    check(
      "browser web session destroyed by the sweep: /authorize falls back to the login page",
      authPageW.status === 302 && (authPageW.headers.get("location") ?? "").startsWith("/login"),
      `status=${authPageW.status} loc=${authPageW.headers.get("location")}`,
    );

    // The 308 switch is persisted: a restart keeps answering 308 for the
    // deleted source (deleted_accounts + redirects both live in cacophony.db).
    killTree(childRestarted!);
    childRestarted = spawn("npx", ["tsx", "src/index.ts"], {
      cwd: join(import.meta.dirname, ".."),
      detached: true,
      env: {
        ...process.env,
        CACOPHONY_CONFIG: smokeToml,
        CACOPHONY_DATA: dataDir,
        CACOPHONY_PORT: String(port),
        CACOPHONY_DEVICE_SWEEP_INTERVAL_S: "1",
        CACOPHONY_DEVICE_GRACE_S: "2",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    childRestarted.stdout!.setEncoding("utf8");
    childRestarted.stderr!.setEncoding("utf8");
    await waitForServer(childRestarted);
    const redirW308b = await fetch(`${core}/idcert/actor/${wandererFid}`, { redirect: "manual" });
    check(
      "the 308 switch survives a restart (deleted_accounts persisted, §12.2)",
      redirW308b.status === 308,
      `status=${redirW308b.status}`,
    );

    // A re-registered FID starts clean: simulate re-registration by inserting
    // a fresh user row for the freed localpart, log in, and issue an initial
    // ID-Cert — the issuance route must purge the stale 308 redirect and the
    // deleted-account marker so the newcomer does not inherit them.
    const reuseDb = new DatabaseSync(dbPath);
    reuseDb
      .prepare(
        `INSERT INTO users (id, username, display_name, password, created_at, grants, upstream_iss, upstream_sub)
         VALUES (?, ?, NULL, ?, ?, '{}', NULL, NULL)`,
      )
      .run(`u-smoke-reuse-${randomBytes(6).toString("hex")}`, WANDERER.username, JSON.stringify(await hashPassword("wanderer-pass-10")), Math.floor(Date.now() / 1000));
    reuseDb.close();
    const flowW2 = await runFlow(base, {
      jar: new CookieJar(),
      username: WANDERER.username,
      password: "wanderer-pass-10",
      state: "re-register",
      clientHint: "smoke-reuse",
    });
    const authW2 = { Authorization: `Bearer ${flowW2.tokenJson["hsat"] as string}` };
    const issueW2 = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...authW2, "Content-Type": "text/plain" },
      body: (await generateCsr(wandererFid, "sess-wanderer-2")).csrPem,
    });
    const afterReuse = await fetch(`${core}/idcert/actor/${wandererFid}`, { redirect: "manual" });
    const afterReuseJson = (await afterReuse.json().catch(() => null)) as Array<{ invalidatedAt?: string }> | null;
    check(
      "re-registered FID starts clean: stale 308 redirect + deleted marker purged, one live cert",
      issueW2.status === 201 &&
        afterReuse.status === 200 &&
        Array.isArray(afterReuseJson) &&
        afterReuseJson.filter((entry) => entry.invalidatedAt === undefined).length === 1,
      `issue=${issueW2.status} redir=${afterReuse.status} certs=${Array.isArray(afterReuseJson) ? afterReuseJson.length : "?"}`,
    );

    // --- v0.9.0: data export/import (spec §12.5 + §12.7) --------------------------
    // Export: helena (HSAT + recorded key trial over her live cert) pulls a
    // tar.gz; the archive carries her RawR files, ACLs, ID-Certs and the empty
    // messages/crypt_certs placeholders. Import: the SAME archive travels to
    // the home-a instance (restarted for this block) into bootstrapadmin's
    // account behind the §6.6 sensitive gate — byte-identical resources, ACLs
    // preserved, idempotent re-import, RID conflicts answered per §7.3.1.
    const expNoteBody = "export note body v1";
    const expNoteUpload = await fetch(`${core}/resource/export-note.txt?resourceAccessProperties=${accessPublic}`, {
      method: "POST",
      headers: { ...persAuth, "Content-Type": "text/plain" },
      body: expNoteBody,
    });
    const expAccess = encodeURIComponent(JSON.stringify({ private: true, public: false, allowlist: ["bootstrapadmin@homea.test"] }));
    const expPicBody = randomBytes(64); // "unknown" binary, but a known image/jxl type
    const expPicUpload = await fetch(`${core}/resource/export-pic-a17f?resourceAccessProperties=${expAccess}`, {
      method: "POST",
      headers: { ...persAuth, "Content-Type": "image/jxl" },
      body: expPicBody,
    });
    check(
      "export setup: helena uploads a public note and a private image/jxl resource (204)",
      expNoteUpload.status === 204 && expPicUpload.status === 204,
      `note=${expNoteUpload.status} pic=${expPicUpload.status}`,
    );

    // A recorded key trial over the CURRENT live cert — the /data gate.
    const expChal = await fetch(`${core}/session/auth`);
    const expTrialJson = (await expChal.json()) as { trial?: string };
    const expSig = Buffer.from(
      await crypto.subtle.sign("Ed25519", keys.privateKey, Buffer.from(expTrialJson.trial!, "utf8")),
    ).toString("hex");
    const expCompletion = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: expSig, fid: migHelenaFid, serialNumber: migSerialCurrent }),
    });
    const expHeader = JSON.stringify([{ signature: expSig, fid: migHelenaFid, serialNumber: migSerialCurrent }]);
    const exportResp = await fetch(`${core}/data`, { headers: { ...persAuth, "X-P2-core-keytrial": expHeader } });
    const expDisposition = exportResp.headers.get("content-disposition") ?? "";
    const exportBody = Buffer.from(await exportResp.arrayBuffer());
    check(
      "GET /data with HSAT + recorded key trial -> 200 tar.gz (§12.5/§12.7)",
      expCompletion.status === 200 &&
        exportResp.status === 200 &&
        (exportResp.headers.get("content-type") ?? "") === "application/gzip" &&
        /^attachment; filename="export\d{20}-helena@cacophony\.test\.tar\.gz"$/.test(expDisposition) &&
        exportBody[0] === 0x1f && exportBody[1] === 0x8b,
      `completion=${expCompletion.status} status=${exportResp.status} type=${exportResp.headers.get("content-type")} disp=${expDisposition.slice(0, 80)}`,
    );
    check(
      "GET /data sets Cache-Control: no-store, private (v0.9.1 — a personal export must not sit in caches)",
      (exportResp.headers.get("cache-control") ?? "") === "no-store, private",
      `cache-control=${exportResp.headers.get("cache-control")}`,
    );

    // Archive contents: messages/crypt_certs placeholders, byte-exact rawr
    // files (the extensionless RID got .jxl appended), the p2al mapping and
    // every stored ID-Cert as parseable PEM.
    const expTarEntries = parseTar(gunzipSync(exportBody));
    const expFiles = new Map(expTarEntries.filter((e) => e.type === "file").map((e) => [e.name, e.data] as const));
    const expP2al = JSON.parse((expFiles.get("rawr/access_properties.p2al") ?? Buffer.from("[]")).toString("utf8")) as Array<Record<string, { private?: boolean; public?: boolean; allowlist?: string[] }>>;
    const expPemCount = [...expFiles.keys()].filter((n) => n.startsWith("certs/")).length;
    const expPemsParse = [...expFiles.entries()]
      .filter(([n]) => n.startsWith("certs/"))
      .every(([, data]) => new X509Certificate(data.toString("utf8")).serialNumber !== undefined);
    const expP2alNote = expP2al.find((entry) => Object.keys(entry)[0] === "export-note.txt");
    const expP2alPic = expP2al.find((entry) => Object.keys(entry)[0] === "export-pic-a17f.jxl");
    check(
      "archive: messages.p2mb + crypt_certs.p2epk are empty JSON arrays; rawr files byte-identical (RID got .jxl)",
      expFiles.get("messages.p2mb")?.toString("utf8") === "[]" &&
        expFiles.get("crypt_certs.p2epk")?.toString("utf8") === "[]" &&
        expFiles.get("rawr/export-note.txt")?.toString("utf8") === expNoteBody &&
        Buffer.compare(expFiles.get("rawr/export-pic-a17f.jxl") ?? Buffer.alloc(0), expPicBody) === 0,
      `messages=${expFiles.get("messages.p2mb")?.toString("utf8")} note=${expFiles.get("rawr/export-note.txt")?.toString("utf8").slice(0, 20)} pic=${expFiles.get("rawr/export-pic-a17f.jxl")?.length}`,
    );
    check(
      "archive: access_properties.p2al carries per-RID ACLs; certs/ has parseable PEM ID-Certs",
      expP2alNote?.["export-note.txt"]?.private === false &&
        expP2alNote?.["export-note.txt"]?.public === true &&
        expP2alPic?.["export-pic-a17f.jxl"]?.private === true &&
        (expP2alPic?.["export-pic-a17f.jxl"]?.allowlist ?? []).includes("bootstrapadmin@homea.test") &&
        expPemCount >= 1 && expPemsParse,
      `p2al=${JSON.stringify(expP2al).slice(0, 120)} certs=${expPemCount}`,
    );

    // The gate: no key trial -> 401; a completion that is someone else's,
    // superseded, or expired -> 403 (same gate semantics as /migration/redirect).
    const exportNoTrial = await fetch(`${core}/data`, { headers: persAuth });
    const exportForeignTrial = await fetch(`${core}/data`, {
      headers: { ...persAuth, "X-P2-core-keytrial": JSON.stringify([{ signature: sigM2Hex, fid: `helena@${HOME_A}`, serialNumber: Number(serialA) }]) },
    });
    const exportStaleTrial = await fetch(`${core}/data`, {
      headers: { ...persAuth, "X-P2-core-keytrial": JSON.stringify([{ signature: migSigHex, fid: migHelenaFid, serialNumber: migSerial }]) },
    });
    check(
      "GET /data without a key trial -> 401; with someone else's / superseded-serial completion -> 403",
      exportNoTrial.status === 401 && exportForeignTrial.status === 403 && exportStaleTrial.status === 403,
      `no=${exportNoTrial.status} foreign=${exportForeignTrial.status} stale=${exportStaleTrial.status}`,
    );
    // Expired trial: the same recorded completion, its trial row aged out.
    const ageTrialDb = new DatabaseSync(dbPath);
    ageTrialDb.prepare("UPDATE key_trials SET expires = 1 WHERE trial = ?").run(expTrialJson.trial!);
    ageTrialDb.close();
    const exportExpiredTrial = await fetch(`${core}/data`, { headers: { ...persAuth, "X-P2-core-keytrial": expHeader } });
    check("GET /data with an EXPIRED trial completion -> 403 (§12.4.2)", exportExpiredTrial.status === 403, `status=${exportExpiredTrial.status}`);

    // Import side: restart home-a (killed during the v0.7.1 persistence
    // block) — its db still holds the bootstrapadmin account and its identity.
    const child2b = spawn("npx", ["tsx", "src/index.ts"], {
      cwd: join(import.meta.dirname, ".."),
      detached: true,
      env: {
        ...child2Env,
        CACOPHONY_DATA: dataDir2,
        CACOPHONY_PORT: String(port2),
        CACOPHONY_DOMAIN: HOME_A,
        CACOPHONY_DEV_LOGIN: "1",
        CACOPHONY_ADMIN_USERNAME: "bootstrapadmin",
        CACOPHONY_ADMIN_PASSWORD: "bootstrap-pass-123",
        // v0.9.1: deliberately tight import ceilings on this instance so the
        // 413 guards are exercised with small test archives.
        CACOPHONY_IMPORT_MAX_BODY_BYTES: "16384",
        CACOPHONY_IMPORT_MAX_FILES: "32",
        CACOPHONY_IMPORT_MAX_UNPACKED_BYTES: String(128 * 1024),
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    child2b.stdout!.setEncoding("utf8");
    child2b.stderr!.setEncoding("utf8");
    await waitForServer(child2b);
    const devCore = `${devBase}/.p2/core/v1`;
    const adminFlow = await runFlow(devBase, {
      jar: new CookieJar(),
      username: "bootstrapadmin",
      password: "bootstrap-pass-123",
      state: "import-login",
      redirectUri: "http://127.0.0.1/callback",
    });
    const adminHsat = adminFlow.tokenJson["hsat"] as string;
    const adminAuth = { Authorization: `Bearer ${adminHsat}` };
    check(
      "import setup: home-a restarted, bootstrapadmin login mints an HSAT",
      typeof adminHsat === "string" && adminHsat.length > 0,
      `len=${(adminHsat ?? "").length}`,
    );

    // §6.6 gate on POST /migration/data: 401 challenge, 403 on a bad proof.
    const impChallenge = await fetch(`${devCore}/migration/data`, { method: "POST", headers: adminAuth });
    const impChallengeJson = (await impChallenge.json()) as { type?: string; nonce?: string; max_auth_age?: number };
    const impGarbage = await fetch(`${devCore}/migration/data`, {
      method: "POST",
      headers: { ...adminAuth, "X-P2-Sensitive-Solution": "not.a.jwt" },
    });
    check(
      "POST /migration/data without proof -> 401 sensitive_action_required; malformed proof -> 403 (§6.6)",
      impChallenge.status === 401 &&
        impChallengeJson.type === "sensitive_action_required" &&
        (impChallengeJson.nonce ?? "").length >= 32 &&
        impGarbage.status === 403,
      `challenge=${impChallenge.status} nonce=${(impChallengeJson.nonce ?? "").length} garbage=${impGarbage.status}`,
    );

    // Foreign Bearer: import happens at the new home server's own account.
    const impChalForeign = await fetch(`${core}/session/auth`);
    const impTrialForeign = ((await impChalForeign.json()) as { trial?: string }).trial!;
    const impSigForeign = Buffer.from(
      await crypto.subtle.sign("Ed25519", csrA.keys.privateKey, Buffer.from(impTrialForeign, "utf8")),
    ).toString("hex");
    const impCompleteForeign = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: impSigForeign, fid: `helena@${HOME_A}`, serialNumber: Number(serialA) }),
    });
    const impForeignFsat = ((await impCompleteForeign.json()) as { fsat?: string }).fsat;
    const importForeign = await fetch(`${core}/migration/data`, {
      method: "POST",
      headers: { Authorization: `Bearer ${impForeignFsat}` },
    });
    check(
      "POST /migration/data with a foreign FSAT -> 403 (import is for local accounts, §12.5)",
      impCompleteForeign.status === 200 && importForeign.status === 403,
      `completion=${impCompleteForeign.status} import=${importForeign.status}`,
    );

    // The genuine import: fresh re-auth proof + the exported archive bytes.
    const impProof = await runFlow(devBase, {
      jar: new CookieJar(),
      username: "bootstrapadmin",
      password: "bootstrap-pass-123",
      nonce: impChallengeJson.nonce!,
      prompt: "login",
      maxAge: "0",
      state: "import-proof",
      redirectUri: "http://127.0.0.1/callback",
    });
    const importResp = await fetch(`${devCore}/migration/data`, {
      method: "POST",
      headers: { ...adminAuth, "Content-Type": "application/gzip", "X-P2-Sensitive-Solution": impProof.idToken },
      body: new Uint8Array(exportBody),
    });
    const importText = await importResp.text();
    check(
      "POST /migration/data with a valid proof + the export archive -> 202, empty body (§12.5 step 4)",
      importResp.status === 202 && importText === "",
      `status=${importResp.status} body=${importText.slice(0, 60)}`,
    );

    // Byte fidelity + ACL: the public note reads anonymously; the private
    // image is 404 for strangers and byte-identical for the owner, with the
    // exported access properties preserved.
    const impNoteRead = await fetch(`${devCore}/resource/export-note.txt`);
    const impPicAnon = await fetch(`${devCore}/resource/export-pic-a17f.jxl`);
    const impPicRead = await fetch(`${devCore}/resource/export-pic-a17f.jxl`, { headers: adminAuth });
    const impPicInfoResp = await fetch(`${devCore}/resource/export-pic-a17f.jxl/info/`, { headers: adminAuth });
    const impPicInfo = ((await impPicInfoResp.json().catch(() => [])) as Array<{
      access?: { private?: boolean; public?: boolean; allowlist?: string[] };
    }>)[0];
    check(
      "imported resources: public note byte-identical anonymously; private image ambiguous-404 for strangers, byte-identical for the owner",
      impNoteRead.status === 200 && (await impNoteRead.arrayBuffer().then((b) => Buffer.from(b).toString("utf8"))) === expNoteBody &&
        impPicAnon.status === 404 &&
        impPicRead.status === 200 &&
        Buffer.compare(Buffer.from(await impPicRead.arrayBuffer()), expPicBody) === 0,
      `note=${impNoteRead.status} anonPic=${impPicAnon.status} ownerPic=${impPicRead.status}`,
    );
    check(
      "imported resource keeps the exported access properties (private + allowlist, §12.7 p2al)",
      impPicInfo?.access?.private === true && impPicInfo?.access?.public === false && (impPicInfo?.access?.allowlist ?? []).includes("bootstrapadmin@homea.test"),
      JSON.stringify(impPicInfo?.access),
    );

    // Re-import of the same archive is idempotent: 202, no duplicate rows.
    // (A FRESH challenge each time — sensitive nonces are single-use, §6.6.)
    const impChal2 = await fetch(`${devCore}/migration/data`, { method: "POST", headers: adminAuth });
    const impChal2Json = (await impChal2.json()) as { nonce?: string };
    const impProof2 = await runFlow(devBase, {
      jar: new CookieJar(),
      username: "bootstrapadmin",
      password: "bootstrap-pass-123",
      nonce: impChal2Json.nonce!,
      prompt: "login",
      maxAge: "0",
      state: "import-proof-2",
      redirectUri: "http://127.0.0.1/callback",
    });
    const reimportResp = await fetch(`${devCore}/migration/data`, {
      method: "POST",
      headers: { ...adminAuth, "Content-Type": "application/gzip", "X-P2-Sensitive-Solution": impProof2.idToken },
      body: new Uint8Array(exportBody),
    });
    const adminListRaw = (await (await fetch(`${devCore}/resource/resources?limit=500`, { headers: adminAuth })).json().catch(() => [])) as Array<{ resourceInformation?: { resourceId?: string } }>;
    const adminRids = adminListRaw.map((r) => r.resourceInformation?.resourceId ?? "");
    check(
      "re-importing the same archive -> 202 idempotent (identical RIDs skipped, no duplicates)",
      reimportResp.status === 202 &&
        adminRids.filter((rid) => rid === "export-note.txt").length === 1 &&
        adminRids.filter((rid) => rid === "export-pic-a17f.jxl").length === 1,
      `status=${reimportResp.status} note=${adminRids.filter((rid) => rid === "export-note.txt").length} pic=${adminRids.filter((rid) => rid === "export-pic-a17f.jxl").length}`,
    );

    // RID conflicts per §7.3.1 — and the import is all-or-nothing: a conflict
    // anywhere leaves NO partial rows behind. The crafted archive also carries
    // a fresh file to prove the rollback.
    const craftArchive = (files: Array<{ name: string; data: Buffer }>): Buffer =>
      gzipSync(buildTar(files.map((f) => ({ name: f.name, data: f.data }))));
    // Sensitive nonces are single-use (§6.6) — every import POST needs its own
    // challenge + re-auth proof, even the ones that will fail on the archive.
    const freshImportProof = async (): Promise<Record<string, string>> => {
      const chal = await fetch(`${devCore}/migration/data`, { method: "POST", headers: adminAuth });
      const chalJson = (await chal.json()) as { nonce?: string };
      const proof = await runFlow(devBase, {
        jar: new CookieJar(),
        username: "bootstrapadmin",
        password: "bootstrap-pass-123",
        nonce: chalJson.nonce!,
        prompt: "login",
        maxAge: "0",
        state: `import-${randomBytes(4).toString("hex")}`,
        redirectUri: "http://127.0.0.1/callback",
      });
      return { "X-P2-Sensitive-Solution": proof.idToken };
    };
    const impChal3 = await fetch(`${devCore}/migration/data`, { method: "POST", headers: adminAuth });
    const impChal3Json = (await impChal3.json()) as { nonce?: string };
    const impProof3 = await runFlow(devBase, {
      jar: new CookieJar(),
      username: "bootstrapadmin",
      password: "bootstrap-pass-123",
      nonce: impChal3Json.nonce!,
      prompt: "login",
      maxAge: "0",
      state: "import-proof-3",
      redirectUri: "http://127.0.0.1/callback",
    });
    const impProofHeader = { "X-P2-Sensitive-Solution": impProof3.idToken };
    const clashUpload = await fetch(`${devCore}/resource/clash.txt?resourceAccessProperties=${accessPublic}`, {
      method: "POST",
      headers: { ...adminAuth, "Content-Type": "text/plain" },
      body: "already here",
    });
    const clashImport = await fetch(`${devCore}/migration/data`, {
      method: "POST",
      headers: { ...adminAuth, "Content-Type": "application/gzip", ...impProofHeader },
      body: new Uint8Array(craftArchive([
        { name: "messages.p2mb", data: Buffer.from("[]", "utf8") },
        { name: "rawr/clash.txt", data: Buffer.from("clashing content v9", "utf8") },
        { name: "rawr/fresh-file.txt", data: Buffer.from("fresh content", "utf8") },
        { name: "rawr/access_properties.p2al", data: Buffer.from(JSON.stringify([
          { "clash.txt": { private: false, public: true } },
          { "fresh-file.txt": { private: false, public: true } },
        ]), "utf8") },
        { name: "crypt_certs.p2epk", data: Buffer.from("[]", "utf8") },
      ])),
    });
    const freshAfterClash = await fetch(`${devCore}/resource/fresh-file.txt`);
    check(
      "self-owned RID with different content -> 409 DUPLICATE_RID; the import is atomic (fresh file NOT partially imported)",
      clashUpload.status === 204 && clashImport.status === 409 && freshAfterClash.status === 404,
      `upload=${clashUpload.status} import=${clashImport.status} fresh=${freshAfterClash.status}`,
    );

    // A RID owned by ANOTHER actor: the ambiguous 404 (§7.3.1).
    const homeaHelenLogin = await fetch(`${devBase}/.p2/dev/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fid: `helena@${HOME_A}` }),
    });
    const homeaHelenAuth = { Authorization: `Bearer ${((await homeaHelenLogin.json()) as { hsat?: string }).hsat}` };
    const stolenUpload = await fetch(`${devCore}/resource/stolen.txt?resourceAccessProperties=${accessPublic}`, {
      method: "POST",
      headers: { ...homeaHelenAuth, "Content-Type": "text/plain" },
      body: "hers",
    });
    const stolenImport = await fetch(`${devCore}/migration/data`, {
      method: "POST",
      headers: { ...adminAuth, "Content-Type": "application/gzip", ...(await freshImportProof()) },
      body: new Uint8Array(craftArchive([
        { name: "messages.p2mb", data: Buffer.from("[]", "utf8") },
        { name: "rawr/stolen.txt", data: Buffer.from("mine now", "utf8") },
        { name: "rawr/access_properties.p2al", data: Buffer.from(JSON.stringify([
          { "stolen.txt": { private: false, public: true } },
        ]), "utf8") },
      ])),
    });
    check(
      "RID owned by another actor -> ambiguous 404, never a reveal (§7.3.1)",
      stolenUpload.status === 204 && stolenImport.status === 404,
      `upload=${stolenUpload.status} import=${stolenImport.status}`,
    );

    // Malformed archives: not gzip, gzip-not-tar, non-empty messages. Each
    // POST consumes its own single-use proof (§6.6), so they all carry a
    // fresh one — the failures below are archive-side, not proof-side.
    const badNotGzip = await fetch(`${devCore}/migration/data`, {
      method: "POST",
      headers: { ...adminAuth, "Content-Type": "application/gzip", ...(await freshImportProof()) },
      body: "this is not a gzip stream",
    });
    const badNotTar = await fetch(`${devCore}/migration/data`, {
      method: "POST",
      headers: { ...adminAuth, "Content-Type": "application/gzip", ...(await freshImportProof()) },
      body: new Uint8Array(gzipSync(Buffer.from("just some gzip payload, not a tarball", "utf8"))),
    });
    const badMessages = await fetch(`${devCore}/migration/data`, {
      method: "POST",
      headers: { ...adminAuth, "Content-Type": "application/gzip", ...(await freshImportProof()) },
      body: new Uint8Array(craftArchive([
        { name: "messages.p2mb", data: Buffer.from('[{"idCert":"-----BEGIN CERTIFICATE-----","messages":[]}]', "utf8") },
      ])),
    });
    check(
      "malformed imports -> 400: non-gzip, gzip-of-not-tar, non-empty message batches",
      badNotGzip.status === 400 && badNotTar.status === 400 && badMessages.status === 400,
      `notGzip=${badNotGzip.status} notTar=${badNotTar.status} messages=${badMessages.status}`,
    );
    // --- v0.9.1: tar long names, orphan-free 409s, real cert checks, ceilings --
    // Regression for the reported bug: USTAR's 100-byte name field truncated
    // `rawr/<rid>.<ext>` while access_properties.p2al kept the FULL key, so a
    // 100+-char RID could not be re-imported (its own export rejected it).
    // buildTar now emits USTAR prefix splits or PAX 'x' path records; parseTar
    // additionally reads GNU 'L' and PAX headers — system-tar archives import.
    const craftImport = (rawrFiles: Array<{ name: string; data: Buffer }>): Buffer => {
      const accessEntries = rawrFiles.map((f) => ({ [f.name]: { private: false, public: true } }));
      return gzipSync(buildTar([
        { name: "messages.p2mb", data: Buffer.from("[]", "utf8") },
        ...rawrFiles.map((f) => ({ name: `rawr/${f.name}`, data: f.data })),
        { name: "rawr/access_properties.p2al", data: Buffer.from(JSON.stringify(accessEntries), "utf8") },
      ]));
    };

    // Unit: max-length RID + appended extension -> 132-byte tar name, roundtrip.
    const longRid128 = "x".repeat(128);
    const longRidBody = randomBytes(48);
    const unitExport = buildExportArchive({
      fid: "helena@cacophony.test",
      resources: [{ rid: longRid128, bytes: longRidBody, access: { private: true, public: false }, contentType: "image/jxl" }],
      certsPem: [],
    });
    let unitRoundtripOk = false;
    let unitRoundtripDetail = "not reached";
    try {
      const unitParsed = parseImportArchive(unitExport.body);
      const unitResource = unitParsed.resources.find((r) => r.rid === `${longRid128}.jxl`);
      unitRoundtripOk = unitResource !== undefined && Buffer.compare(unitResource.bytes, longRidBody) === 0;
      unitRoundtripDetail = `ridLengths=${unitParsed.resources.map((r) => r.rid.length).join(",")}`;
    } catch (error) {
      unitRoundtripDetail = String((error as Error).message);
    }
    check(
      "v0.9.1 unit: 128-char RID + .jxl (132-byte tar name) roundtrips export -> import parse",
      unitRoundtripOk,
      unitRoundtripDetail,
    );

    // End-to-end: helena uploads the max-length RID, re-exports (fresh key
    // trial — the earlier one was aged out for the expiry test), the archive
    // carries the full 132-byte name, GNU tar lists it, and home-a imports it.
    const longRidUpload = await fetch(`${core}/resource/${longRid128}?resourceAccessProperties=${accessPublic}`, {
      method: "POST",
      headers: { ...persAuth, "Content-Type": "image/jxl" },
      body: new Uint8Array(longRidBody),
    });
    const expChal2 = await fetch(`${core}/session/auth`);
    const expTrial2Json = (await expChal2.json()) as { trial?: string };
    const expSig2 = Buffer.from(
      await crypto.subtle.sign("Ed25519", keys.privateKey, Buffer.from(expTrial2Json.trial!, "utf8")),
    ).toString("hex");
    const expCompletion2 = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: expSig2, fid: migHelenaFid, serialNumber: migSerialCurrent }),
    });
    const expHeader2 = JSON.stringify([{ signature: expSig2, fid: migHelenaFid, serialNumber: migSerialCurrent }]);
    const export2Resp = await fetch(`${core}/data`, { headers: { ...persAuth, "X-P2-core-keytrial": expHeader2 } });
    const export2Body = Buffer.from(await export2Resp.arrayBuffer());
    const export2Files = new Map(
      parseTar(gunzipSync(export2Body)).filter((e) => e.type === "file").map((e) => [e.name, e.data] as const),
    );
    const longRidName = `rawr/${longRid128}.jxl`;
    const tarTmpDir = mkdtempSync(join(tmpdir(), "cacophony-smoke-tar-"));
    const tarTmpGz = join(tarTmpDir, "export.tar.gz");
    writeFileSync(tarTmpGz, export2Body);
    const tarList = spawnSync("tar", ["-tzf", tarTmpGz], { encoding: "utf8" });
    check(
      "v0.9.1: 128-char RID exported with the FULL 132-byte tar name (byte-identical, GNU tar lists it, p2al key matches)",
      longRidUpload.status === 204 &&
        expCompletion2.status === 200 &&
        export2Resp.status === 200 &&
        Buffer.compare(export2Files.get(longRidName) ?? Buffer.alloc(0), longRidBody) === 0 &&
        tarList.status === 0 &&
        tarList.stdout.includes(longRidName) &&
        JSON.parse((export2Files.get("rawr/access_properties.p2al") ?? Buffer.from("[]")).toString("utf8")).some(
          (entry: Record<string, unknown>) => Object.keys(entry)[0] === `${longRid128}.jxl`,
        ),
      `upload=${longRidUpload.status} completion=${expCompletion2.status} export=${export2Resp.status} tar=${tarList.status} nameInTar=${tarList.stdout.includes(longRidName)}`,
    );

    // Import the re-export with the long RID into home-a: 202 + byte fidelity.
    // The import recovers the RID by stripping the appended ".jxl" (only then
    // does the 132-char file name fit the 128-char cap), and re-downloads as
    // the extensionless RID with Content-Type image/jxl (v0.9.1).
    const longRidImport = await fetch(`${devCore}/migration/data`, {
      method: "POST",
      headers: { ...adminAuth, "Content-Type": "application/gzip", ...(await freshImportProof()) },
      body: new Uint8Array(export2Body),
    });
    const longRidRead = await fetch(`${devCore}/resource/${longRid128}`, { headers: adminAuth });
    check(
      "v0.9.1: instance A -> instance B roundtrip for the 128-char RID (202; extension recovered, byte-identical re-download)",
      longRidImport.status === 202 &&
        longRidRead.status === 200 &&
        (longRidRead.headers.get("content-type") ?? "") === "image/jxl" &&
        Buffer.compare(Buffer.from(await longRidRead.arrayBuffer()), longRidBody) === 0,
      `import=${longRidImport.status} read=${longRidRead.status} type=${longRidRead.headers.get("content-type")}`,
    );

    // An archive made by the SYSTEM tar (PAX format, 115-char RID): import OK.
    const sysRid = "z".repeat(115);
    const sysDir = join(tarTmpDir, "src");
    mkdirSync(join(sysDir, "rawr"), { recursive: true });
    writeFileSync(join(sysDir, "messages.p2mb"), "[]");
    writeFileSync(join(sysDir, "rawr", `${sysRid}.txt`), "system tar made this");
    writeFileSync(join(sysDir, "rawr", "access_properties.p2al"), JSON.stringify([{ [`${sysRid}.txt`]: { private: false, public: true } }]));
    writeFileSync(join(sysDir, "crypt_certs.p2epk"), "[]");
    const sysArchivePath = join(tarTmpDir, "sys.tar.gz");
    const sysTar = spawnSync("tar", ["--format", "pax", "-czf", sysArchivePath, "-C", sysDir, "."], { encoding: "utf8" });
    const sysImport = await fetch(`${devCore}/migration/data`, {
      method: "POST",
      headers: { ...adminAuth, "Content-Type": "application/gzip", ...(await freshImportProof()) },
      body: readFileSync(sysArchivePath),
    });
    const sysRead = await fetch(`${devCore}/resource/${sysRid}.txt`);
    check(
      "v0.9.1: an archive created by the system tar (PAX, 115-char RID) imports; GNU long-name archives too",
      sysTar.status === 0 && sysImport.status === 202 && (await sysRead.text()) === "system tar made this",
      `tar=${sysTar.status} import=${sysImport.status} read=${sysRead.status}`,
    );

    // The 409 path must leave NO orphan blob: the conflicting content never
    // reached the blobs dir (hash-only comparison since v0.9.1).
    const clashOrphanSha = createHash("sha256").update("clashing content v9").digest("hex");
    check(
      "v0.9.1: a 409 DUPLICATE_RID import writes no orphan blob file (hash-only conflict check)",
      !existsSync(join(dataDir2, "blobs", clashOrphanSha)),
      `orphanBlob=${existsSync(join(dataDir2, "blobs", clashOrphanSha))}`,
    );

    // certs/: a file that LOOKS like a PEM (BEGIN marker) but is not a
    // certificate is rejected by the real X.509 parse (v0.9.1).
    const badCertImport = await fetch(`${devCore}/migration/data`, {
      method: "POST",
      headers: { ...adminAuth, "Content-Type": "application/gzip", ...(await freshImportProof()) },
      body: new Uint8Array(gzipSync(buildTar([
        { name: "messages.p2mb", data: Buffer.from("[]", "utf8") },
        { name: "certs/forged.pem", data: Buffer.from("-----BEGIN CERTIFICATE-----\nZm9yZ2VkIG5vdCBhIGNlcnQ=\n-----END CERTIFICATE-----\n", "utf8") },
      ]))),
    });
    check(
      "v0.9.1: certs/ validated by a real X509Certificate parse — lookalike PEM -> 400",
      badCertImport.status === 400,
      `status=${badCertImport.status}`,
    );

    // RID length follows config.rawr.max_rid_chars (128): 129 chars -> 400.
    const ridTooLongImport = await fetch(`${devCore}/migration/data`, {
      method: "POST",
      headers: { ...adminAuth, "Content-Type": "application/gzip", ...(await freshImportProof()) },
      body: new Uint8Array(craftImport([{ name: `${"q".repeat(129)}.txt`, data: Buffer.from("too long", "utf8") }])),
    });
    check(
      "v0.9.1: imported RID over config.rawr.max_rid_chars (129 > 128) -> 400",
      ridTooLongImport.status === 400,
      `status=${ridTooLongImport.status}`,
    );

    // Import ceilings (config.migration.* on this instance: 16 KiB body,
    // 32 files, 128 KiB unpacked): each violation answers 413.
    const manyFiles: Array<{ name: string; data: Buffer }> = Array.from({ length: 34 }, (_, i) => ({
      name: `bulk-${String(i).padStart(3, "0")}.txt`,
      data: Buffer.from(`bulk file ${i}`, "utf8"),
    }));
    const filesLimitImport = await fetch(`${devCore}/migration/data`, {
      method: "POST",
      headers: { ...adminAuth, "Content-Type": "application/gzip", ...(await freshImportProof()) },
      body: new Uint8Array(craftImport(manyFiles)),
    });
    const unpackedLimitImport = await fetch(`${devCore}/migration/data`, {
      method: "POST",
      headers: { ...adminAuth, "Content-Type": "application/gzip", ...(await freshImportProof()) },
      body: new Uint8Array(craftImport([{ name: "huge.bin", data: randomBytes(150 * 1024) }])),
    });
    const bodyLimitImport = await fetch(`${devCore}/migration/data`, {
      method: "POST",
      headers: { ...adminAuth, "Content-Type": "application/gzip", ...(await freshImportProof()) },
      body: new Uint8Array(craftImport([{ name: "packed.bin", data: randomBytes(20 * 1024) }])),
    });
    check(
      "v0.9.1: import ceilings -> 413: more files than configured, unpacked bytes over cap, gzip body over cap",
      filesLimitImport.status === 413 && unpackedLimitImport.status === 413 && bodyLimitImport.status === 413,
      `files=${filesLimitImport.status} unpacked=${unpackedLimitImport.status} body=${bodyLimitImport.status}`,
    );

    // v0.10.1: the body cap fires BEFORE the body is buffered — two raw-HTTP
    // probes against this instance's 16 KiB cap, both with the client NEVER
    // finishing the request body. (v0.10.0 read the whole body with
    // arrayBuffer() before checking, so the oversized declared length would
    // hang forever waiting for 32 MiB that never arrive, and the chunked
    // stream would never end either.)
    const rawImportPath = "/.p2/core/v1/migration/data";
    const declaredProof = await freshImportProof();
    const declaredProbe = await new Promise<number>((resolve) => {
      const req = httpRequest(
        {
          host: "127.0.0.1",
          port: port2,
          path: rawImportPath,
          method: "POST",
          headers: { ...adminAuth, "Content-Type": "application/gzip", ...declaredProof, "Content-Length": String(32 * 1024 * 1024) },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
          req.destroy();
        },
      );
      req.on("error", () => resolve(-1));
      req.setTimeout(10_000, () => {
        req.destroy();
        resolve(-2);
      });
      // The first 4 KiB slice of the "32 MiB" body — end() is never called.
      req.write(Buffer.alloc(4096));
    });
    const chunkedProof = await freshImportProof();
    const chunkedProbe = await new Promise<number>((resolve) => {
      const req = httpRequest(
        {
          host: "127.0.0.1",
          port: port2,
          path: rawImportPath,
          method: "POST",
          // No Content-Length -> Node falls back to Transfer-Encoding: chunked.
          headers: { ...adminAuth, "Content-Type": "application/gzip", ...chunkedProof },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
          req.destroy();
        },
      );
      req.on("error", () => resolve(-1));
      req.setTimeout(10_000, () => {
        req.destroy();
        resolve(-2);
      });
      // 6 x 4 KiB = 24 KiB > 16 KiB cap, request never ended.
      for (let i = 0; i < 6; i += 1) req.write(Buffer.alloc(4 * 1024));
    });
    check(
      "v0.10.1: an oversized declared Content-Length answers 413 before any body byte is read; an unfinished chunked stream is capped mid-flight (413, rest never buffered)",
      declaredProbe === 413 && chunkedProbe === 413,
      `declared=${declaredProbe} chunked=${chunkedProbe}`,
    );

    // Store unit: blob creation tracking + orphan release (the machinery the
    // route's ROLLBACK path relies on).
    const unitBlobDir = mkdtempSync(join(tmpdir(), "cacophony-smoke-blob-"));
    const unitBlobStore = new RawrStore(new Store(unitBlobDir), unitBlobDir, { quotaBytes: 1024 * 1024, maxRidChars: 128 }, new EventBus());
    const unitBlob = Buffer.from("unit blob content v0.9.1", "utf8");
    const blobFirst = unitBlobStore.ensureBlobTracked(unitBlob);
    const blobAgain = unitBlobStore.ensureBlobTracked(unitBlob);
    unitBlobStore.releaseBlobs([blobFirst.sha256]); // no rows reference it -> unlinked
    const blobGone = !existsSync(join(unitBlobDir, "blobs", blobFirst.sha256));
    rmSync(unitBlobDir, { recursive: true, force: true });
    check(
      "v0.9.1 unit: ensureBlobTracked reports creation once; releaseBlobs unlinks unreferenced blobs (rollback cleanup)",
      blobFirst.created && !blobAgain.created && blobGone,
      `created=${blobFirst.created} repeat=${blobAgain.created} released=${blobGone}`,
    );
    rmSync(tarTmpDir, { recursive: true, force: true });

    // --- v0.10.0: private keys encrypted at rest (identity.json, oidc_key.json) --
    // All live instances booted with CACOPHONY_KEY_PASSPHRASE in their env;
    // every restart in this suite already proved a same-passphrase reboot.
    // Here: on-disk envelopes carry no PEM/JWK-private material; the envelope
    // holds the LIVE server identity; wrong/absent passphrase and tampered
    // envelopes fail closed; plaintext -> encrypted migration keeps cert,
    // serial and OIDC kid byte-identical; the passphrase-file path enforces
    // 0600; and the dev opt-out keeps working (it booted the plaintext
    // instance below).
    const vaultDirs = [dataDir, dataDir2, dataDir3];
    const envelopeOk = vaultDirs.every((dir) =>
      ["identity.json", "oidc_key.json"].every((name) => {
        const text = readFileSync(join(dir, name), "utf8");
        const mode = statSync(join(dir, name)).mode & 0o777;
        return (
          text.includes('"cacophony.keyvault.v1"') &&
          !text.includes("privateKeyJwk") &&
          !text.includes("-----BEGIN") &&
          mode === 0o600
        );
      }),
    );
    check(
      "v0.10.0: identity.json + oidc_key.json of all three instances are v1 envelopes (no PEM/private JWK on disk, 0600)",
      envelopeOk,
      `envelopes=${envelopeOk}`,
    );

    // The encrypted envelope holds the LIVE identity: the served server
    // ID-Cert equals the cert decrypted from disk.
    const liveServerCert = ((await (await fetch(`${core}/idcert/server`)).json()) as { idCertPem?: string }).idCertPem ?? "";
    const identityOnDisk = readEncryptedJson(join(dataDir, "identity.json"), "identity.json", SMOKE_KEY_PASSPHRASE) as {
      certPem?: string;
    };
    check(
      "v0.10.0: the envelope on disk decrypts to the live server identity (cert PEM byte-identical)",
      identityOnDisk.certPem === liveServerCert,
      `match=${identityOnDisk.certPem === liveServerCert}`,
    );

    // Vault unit: passphrase resolution (empty env var, permissive file mode,
    // missing file, 0600 file with trailing newline) + tamper/wrong-pass and
    // in-place plaintext migration.
    const unitVaultDir = mkdtempSync(join(tmpdir(), "cacophony-smoke-vault-"));
    const expectKeyVaultError = async (fn: () => unknown, pattern: RegExp): Promise<boolean> => {
      try {
        const result = fn();
        if (result instanceof Promise) await result;
        return false;
      } catch (error) {
        return error instanceof KeyVaultError && pattern.test(error.message);
      }
    };
    const passFile = join(unitVaultDir, "passphrase.txt");
    writeFileSync(passFile, "file-pass-9\n");
    chmodSync(passFile, 0o600);
    const unitPassFile = readPassphrase({ CACOPHONY_KEY_PASSPHRASE_FILE: passFile } as NodeJS.ProcessEnv);
    chmodSync(passFile, 0o644);
    check(
      "v0.10.0 unit: readPassphrase — 0600 file (newline stripped) works; 0644 file, missing file, empty env var all fail closed; none set -> null",
      unitPassFile === "file-pass-9" &&
        (await expectKeyVaultError(() => readPassphrase({ CACOPHONY_KEY_PASSPHRASE_FILE: passFile } as NodeJS.ProcessEnv), /0600/)) &&
        (await expectKeyVaultError(() => readPassphrase({ CACOPHONY_KEY_PASSPHRASE_FILE: join(unitVaultDir, "nope") } as NodeJS.ProcessEnv), /does not exist/)) &&
        (await expectKeyVaultError(() => readPassphrase({ CACOPHONY_KEY_PASSPHRASE: "" } as NodeJS.ProcessEnv), /empty/)) &&
        readPassphrase({} as NodeJS.ProcessEnv) === null,
      `file=${unitPassFile}`,
    );

    const vaultPath = join(unitVaultDir, "identity.json");
    writeEncryptedJson(vaultPath, "identity.json", { privateKeyJwk: { kty: "OKP", d: "unit-secret-d" }, certPem: "x" }, "pass-1");
    const vaultTampered = JSON.parse(readFileSync(vaultPath, "utf8")) as { ciphertext: string };
    vaultTampered.ciphertext = vaultTampered.ciphertext.slice(0, -2) + (vaultTampered.ciphertext.slice(-1) === "a" ? "b" : "a");
    check(
      "v0.10.0 unit: wrong passphrase, tampered ciphertext and a swapped AAD/file binding all fail closed",
      (await expectKeyVaultError(() => decryptJson(readFileSync(vaultPath, "utf8"), "identity.json", "pass-2"), /could not be decrypted/)) &&
        (await expectKeyVaultError(() => decryptJson(JSON.stringify(vaultTampered), "identity.json", "pass-1"), /could not be decrypted/)) &&
        (await expectKeyVaultError(() => decryptJson(readFileSync(vaultPath, "utf8"), "oidc_key.json", "pass-1"), /not a .* envelope/)),
      "all three rejected",
    );

    // --- v0.10.1: envelope scrypt parameters are applied and validated -------
    // A hand-crafted envelope with NON-default params (n=8192, r=4, p=2)
    // decrypts only if the KDF actually uses the recorded params. v0.10.0
    // passed {n,r,p} to scryptSync; Node ignored the lowercase n and used the
    // default cost 16384 — such an envelope only ever worked by accident.
    const kdfDir = mkdtempSync(join(tmpdir(), "cacophony-smoke-kdf-"));
    const kdfPayload = { secret: "kdf-params-applied" };
    const kdfSalt = randomBytes(32);
    const kdfIv = randomBytes(12);
    const kdfKey = scryptSync("pass-kdf", kdfSalt, 32, { N: 8192, r: 4, p: 2 });
    const kdfCipher = createCipheriv("aes-256-gcm", kdfKey, kdfIv);
    kdfCipher.setAAD(Buffer.from("cacophony.keyvault.v1:identity.json", "utf8"));
    const kdfCiphertext = Buffer.concat([
      kdfCipher.update(Buffer.from(JSON.stringify(kdfPayload), "utf8")),
      kdfCipher.final(),
      kdfCipher.getAuthTag(),
    ]);
    const kdfNonDefaultText = JSON.stringify({
      format: "cacophony.keyvault.v1",
      file: "identity.json",
      kdf: { name: "scrypt", n: 8192, r: 4, p: 2, salt: kdfSalt.toString("hex") },
      cipher: { name: "aes-256-gcm", iv: kdfIv.toString("hex") },
      ciphertext: kdfCiphertext.toString("hex"),
    });
    const kdfNonDefault = decryptJson(kdfNonDefaultText, "identity.json", "pass-kdf") as { secret?: string };
    // A v0.10.0-style envelope (default params n=16384, r=8, p=1) roundtrips.
    const kdfV0100Path = join(kdfDir, "identity.json");
    writeEncryptedJson(kdfV0100Path, "identity.json", kdfPayload, "pass-v0100");
    const kdfV0100Text = readFileSync(kdfV0100Path, "utf8");
    const kdfV0100 = decryptJson(kdfV0100Text, "identity.json", "pass-v0100") as { secret?: string };
    check(
      "v0.10.1 unit: envelope scrypt params are applied — a non-default (n=8192,r=4,p=2) envelope decrypts; v0.10.0-style (n=16384,r=8,p=1) envelopes still decrypt",
      kdfNonDefault.secret === "kdf-params-applied" && kdfV0100.secret === "kdf-params-applied" && kdfV0100Text.includes('"n": 16384'),
      `nonDefault=${kdfNonDefault.secret ?? "REJECTED"} v0100=${kdfV0100.secret ?? "REJECTED"}`,
    );

    // Param tamper: a valid-but-different rewrite changes the derived key, so
    // GCM authentication fails (indistinguishable from a wrong passphrase).
    const kdfBase = JSON.parse(kdfV0100Text) as { kdf: Record<string, unknown> };
    const kdfEnvelopeWith = (patch: Record<string, unknown>): string =>
      JSON.stringify({ ...kdfBase, kdf: { ...kdfBase.kdf, ...patch } });
    check(
      "v0.10.1 unit: rewriting a valid envelope's kdf params (n or r) fails authentication — the recorded params are the source of truth",
      (await expectKeyVaultError(() => decryptJson(kdfEnvelopeWith({ n: 8192 }), "identity.json", "pass-v0100"), /could not be decrypted/)) &&
        (await expectKeyVaultError(() => decryptJson(kdfEnvelopeWith({ r: 16 }), "identity.json", "pass-v0100"), /could not be decrypted/)),
      "both rejected",
    );

    // Invalid params never reach the KDF at all: not a power of two, below
    // the cost floor, fractional, missing, zero, or a memory-hungry combo
    // (128*n*r over Node's 32 MiB scrypt maxmemory).
    check(
      "v0.10.1 unit: invalid kdf params (non-power-of-two n, n below floor, missing n, r=0, p=0, fractional r, oversized memory combos) are rejected as malformed",
      (await expectKeyVaultError(() => decryptJson(kdfEnvelopeWith({ n: 100 }), "identity.json", "pass-v0100"), /scrypt parameters are invalid/)) &&
        (await expectKeyVaultError(() => decryptJson(kdfEnvelopeWith({ n: 512 }), "identity.json", "pass-v0100"), /scrypt parameters are invalid/)) &&
        (await expectKeyVaultError(() => decryptJson(kdfEnvelopeWith({ n: undefined }), "identity.json", "pass-v0100"), /scrypt parameters are invalid/)) &&
        (await expectKeyVaultError(() => decryptJson(kdfEnvelopeWith({ r: 0 }), "identity.json", "pass-v0100"), /scrypt parameters are invalid/)) &&
        (await expectKeyVaultError(() => decryptJson(kdfEnvelopeWith({ p: 0 }), "identity.json", "pass-v0100"), /scrypt parameters are invalid/)) &&
        (await expectKeyVaultError(() => decryptJson(kdfEnvelopeWith({ r: 1.5 }), "identity.json", "pass-v0100"), /scrypt parameters are invalid/)) &&
        (await expectKeyVaultError(() => decryptJson(kdfEnvelopeWith({ n: 8192, r: 64 }), "identity.json", "pass-v0100"), /scrypt parameters are invalid/)) &&
        (await expectKeyVaultError(() => decryptJson(kdfEnvelopeWith({ n: 4194304 }), "identity.json", "pass-v0100"), /scrypt parameters are invalid/)),
      "all rejected before any KDF work",
    );
    rmSync(kdfDir, { recursive: true, force: true });

    const migUnitPath = join(unitVaultDir, "oidc_key.json");
    writeFileSync(migUnitPath, JSON.stringify({ privateKeyJwk: { kty: "OKP", d: "plain-d", x: "px" } }));
    const migUnit = await loadOrCreateSecret<Record<string, unknown>>({
      path: migUnitPath,
      fileName: "oidc_key.json",
      passphrase: "pass-1",
      create: async () => { throw new Error("create must not run"); },
    });
    const migUnitAgain = await loadOrCreateSecret<Record<string, unknown>>({
      path: migUnitPath,
      fileName: "oidc_key.json",
      passphrase: "pass-1",
      create: async () => { throw new Error("create must not run"); },
    });
    const migUnitText = readFileSync(migUnitPath, "utf8");
    check(
      "v0.10.0 unit: plaintext secret migrates in place once (payload preserved, plaintext gone); encrypted + no passphrase / plaintext + no passphrase fail closed",
      migUnit.migrated === true && migUnitAgain.migrated === false &&
        migUnitAgain.value["privateKeyJwk"] !== undefined &&
        migUnitText.includes('"cacophony.keyvault.v1"') && !migUnitText.includes("plain-d") &&
        (await expectKeyVaultError(async () => { await loadOrCreateSecret({ path: migUnitPath, fileName: "oidc_key.json", passphrase: null, create: async () => ({}) }); }, /encrypted at rest/)) &&
        (await expectKeyVaultError(async () => { await loadOrCreateSecret({ path: vaultPath, fileName: "identity.json", passphrase: null, create: async () => ({}) }); }, /no passphrase was provided/)),
      `migrated=${migUnit.migrated} again=${migUnitAgain.migrated}`,
    );
    rmSync(unitVaultDir, { recursive: true, force: true });

    // E2E plaintext -> encrypted migration on a real instance: boot the dev
    // opt-out (plaintext keys), capture cert + kid, reboot WITH a passphrase
    // (in-place migration), then reboot again (encrypted, no re-migration).
    const migData = mkdtempSync(join(tmpdir(), "cacophony-smoke-keyvault-"));
    const migPort = await freePort();
    const migBase = `http://127.0.0.1:${migPort}`;
    const plainEnv = { ...process.env } as Record<string, string | undefined>;
    delete plainEnv["CACOPHONY_KEY_PASSPHRASE"];
    delete plainEnv["CACOPHONY_KEY_PASSPHRASE_UNENCRYPTED"];
    const migChildPlain = spawn("npx", ["tsx", "src/index.ts"], {
      cwd: join(import.meta.dirname, ".."),
      detached: true,
      env: { ...plainEnv, CACOPHONY_DATA: migData, CACOPHONY_PORT: String(migPort), CACOPHONY_KEY_PASSPHRASE_UNENCRYPTED: "1" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    migChildPlain.stdout!.setEncoding("utf8");
    migChildPlain.stderr!.setEncoding("utf8");
    await waitForServer(migChildPlain);
    const migCertBefore = ((await (await fetch(`${migBase}/.p2/core/v1/idcert/server`)).json()) as { idCertPem?: string }).idCertPem ?? "";
    const migKidBefore = (((await (await fetch(`${migBase}/.well-known/jwks.json`)).json()) as { keys?: Array<Record<string, unknown>> }).keys?.[0]?.["kid"] ?? "") as string;
    const migPlainIdentity = readFileSync(join(migData, "identity.json"), "utf8");
    killTree(migChildPlain);

    const encEnv = { ...process.env, CACOPHONY_DATA: migData, CACOPHONY_PORT: String(migPort) } as Record<string, string | undefined>;
    delete encEnv["CACOPHONY_KEY_PASSPHRASE_UNENCRYPTED"];
    const migChildEnc = spawn("npx", ["tsx", "src/index.ts"], {
      cwd: join(import.meta.dirname, ".."),
      detached: true,
      env: encEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    migChildEnc.stdout!.setEncoding("utf8");
    migChildEnc.stderr!.setEncoding("utf8");
    const migEncLogs: string[] = [];
    migChildEnc.stdout!.on("data", (chunk: string) => migEncLogs.push(chunk));
    await waitForServer(migChildEnc);
    const migCertAfter = ((await (await fetch(`${migBase}/.p2/core/v1/idcert/server`)).json()) as { idCertPem?: string }).idCertPem ?? "";
    const migKidAfter = (((await (await fetch(`${migBase}/.well-known/jwks.json`)).json()) as { keys?: Array<Record<string, unknown>> }).keys?.[0]?.["kid"] ?? "") as string;
    const migEncIdentity = readFileSync(join(migData, "identity.json"), "utf8");
    check(
      "v0.10.0: plaintext -> encrypted migration preserves the server identity (cert PEM + OIDC kid unchanged; plaintext contained private JWK, envelope does not)",
      migPlainIdentity.includes("privateKeyJwk") &&
        !migEncIdentity.includes("privateKeyJwk") &&
        migEncIdentity.includes('"cacophony.keyvault.v1"') &&
        migCertBefore === migCertAfter &&
        migKidBefore === migKidAfter &&
        migEncLogs.join("").includes("identity.json migrated") &&
        migEncLogs.join("").includes("oidc_key.json migrated"),
      `plainBefore=${migPlainIdentity.includes("privateKeyJwk")} encAfter=${migEncIdentity.includes('"cacophony.keyvault.v1"')} cert=${migCertBefore === migCertAfter} kid=${migKidBefore === migKidAfter}`,
    );
    killTree(migChildEnc);

    // Reboot on the now-encrypted dir with the same passphrase: boots fine and
    // identity is STILL the same (restart + no re-migration).
    const migChildEnc2 = spawn("npx", ["tsx", "src/index.ts"], {
      cwd: join(import.meta.dirname, ".."),
      detached: true,
      env: encEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    migChildEnc2.stdout!.setEncoding("utf8");
    migChildEnc2.stderr!.setEncoding("utf8");
    await waitForServer(migChildEnc2);
    const migCertRestart = ((await (await fetch(`${migBase}/.p2/core/v1/idcert/server`)).json()) as { idCertPem?: string }).idCertPem ?? "";
    check(
      "v0.10.0: restart of an encrypted data dir with the same passphrase boots and keeps the identity",
      migCertRestart === migCertBefore,
      `cert=${migCertRestart === migCertBefore}`,
    );
    killTree(migChildEnc2);

    // Fail-closed boots on the encrypted dir: wrong passphrase, absent
    // passphrase, empty passphrase — each exits non-zero with a [keyvault]
    // operator message, never a stack trace.
    const failBoot = (env: Record<string, string | undefined>): { code: number | null; err: string } => {
      const res = spawnSync("npx", ["tsx", "src/index.ts"], {
        cwd: join(import.meta.dirname, ".."),
        env: { ...env, CACOPHONY_DATA: migData, CACOPHONY_PORT: String(migPort) } as NodeJS.ProcessEnv,
        encoding: "utf8",
        timeout: 90_000,
      });
      return { code: res.status, err: res.stderr ?? "" };
    };
    const wrongEnv = { ...encEnv, CACOPHONY_KEY_PASSPHRASE: "wrong-passphrase-x" };
    const absentEnv = { ...encEnv } as Record<string, string | undefined>;
    delete absentEnv["CACOPHONY_KEY_PASSPHRASE"];
    const emptyEnv = { ...encEnv, CACOPHONY_KEY_PASSPHRASE: "" };
    const wrongBoot = failBoot(wrongEnv);
    const absentBoot = failBoot(absentEnv);
    const emptyBoot = failBoot(emptyEnv);
    check(
      "v0.10.0: wrong passphrase, absent passphrase, empty passphrase all fail closed at startup ([keyvault] message, non-zero exit)",
      wrongBoot.code !== 0 && /\[keyvault\].*could not be decrypted/.test(wrongBoot.err) &&
        absentBoot.code !== 0 && /\[keyvault\].*no passphrase/.test(absentBoot.err) &&
        emptyBoot.code !== 0 && /\[keyvault\].*empty/.test(emptyBoot.err),
      `wrong=${wrongBoot.code} absent=${absentBoot.code} empty=${emptyBoot.code}`,
    );
    rmSync(migData, { recursive: true, force: true });

    killTree(child2b);

    // --- on-disk state (v0.6.0: one SQLite db, 0600) ---------------------------------
    const dbMode = statSync(dbPath).mode & 0o777;
    check("cacophony.db persisted with 0600", dbMode === 0o600, String(dbMode.toString(8)));
    const dataMode = statSync(dataDir).mode & 0o777;
    check("data dir is 0700", dataMode === 0o700, String(dataMode.toString(8)));
    const onDiskDb = new DatabaseSync(dbPath, { readOnly: true });
    const nonceRows = onDiskDb
      .prepare("SELECT nonce, consumed_at FROM sensitive_nonces")
      .all() as Array<{ nonce: string; consumed_at: number | null }>;
    check(
      "consumed sensitive nonces are stored server-side forever (spec §6.6.1)",
      nonceRows.some((entry) => entry.nonce === nonceA && entry.consumed_at !== null),
      `entries=${nonceRows.length}`,
    );
    const grantRows = onDiskDb
      .prepare("SELECT state, hsat FROM device_grants")
      .all() as Array<{ state: string; hsat: string | null }>;
    check(
      "no consumed/redeemed device grants are left in the db (single-use)",
      grantRows.every((entry) => !(entry.state === "approved" && entry.hsat === null)),
      `entries=${grantRows.length}`,
    );
    onDiskDb.close();
    const blobsMode = statSync(join(dataDir, "blobs")).mode & 0o777;
    check("blobs dir is 0700", blobsMode === 0o700, String(blobsMode.toString(8)));
    const helloBlobPath = join(dataDir, "blobs", createHash("sha256").update("hello cacophony").digest("hex"));
    const blobMode = existsSync(helloBlobPath) ? statSync(helloBlobPath).mode & 0o777 : 0o644;
    check("blob files persisted with 0600", blobMode === 0o600, String(blobMode.toString(8)));

    // --- v0.3.1: WebSessionStore.verifyCsrf fails closed (unit, v0.6.0 db) -----------
    const unitWsDir = join(dataDir, "unit-ws");
    mkdirSync(unitWsDir, { recursive: true });
    const wsUnit = new WebSessionStore(new Store(unitWsDir), 60);
    const wsCreated = wsUnit.create("u-smoke-unit", "unit@cacophony.test");
    check(
      "WebSessionStore.verifyCsrf: empty token -> false, unknown sid -> false, valid token -> true",
      !wsUnit.verifyCsrf(wsCreated.sid, "") &&
        !wsUnit.verifyCsrf("no-such-sid", "") &&
        wsUnit.verifyCsrf(wsCreated.sid, wsUnit.csrfToken(wsCreated.sid)),
    );

    // --- v0.5.1/v0.6.0: DeviceGrantStore.sweepExpired bounds raw HSATs (unit, db) ----
    // Approved-but-unredeemed grants keep their raw HSAT only until expiry +
    // grace (300 s); past that the sweeper force-drops them, so an abandoned
    // device cannot leave a live HSAT in the db forever.
    const unitDevDir = join(dataDir, "unit-dev");
    mkdirSync(unitDevDir, { recursive: true });
    const unitDevStore = new Store(unitDevDir);
    const devUnit = new DeviceGrantStore(unitDevStore);
    const unitNow = Math.floor(Date.now() / 1000);
    // Seed the four scenarios directly in the table (state, expiry, HSAT).
    const insertGrant = unitDevStore.prepare(
      `INSERT INTO device_grants (device_code_hash, user_code, state, user_id, fid, hsat, session,
        client_hint, interval, next_poll_at, expires_at)
       VALUES (?, 'AAAAAAAA', ?, 'u', 'helena@cacophony.test', ?, NULL, 'unit', 5, 0, ?)`,
    );
    insertGrant.run("aa-kept-in-grace", "approved", "RAW-HSAT-KEPT", unitNow - 100); // inside grace
    insertGrant.run("bb-beyond-grace", "approved", "RAW-HSAT-DROPPED", unitNow - 400); // past grace: dropped
    insertGrant.run("cc-expired-pending", "pending", null, unitNow - 400); // plain expired: dropped
    insertGrant.run("dd-still-live", "pending", null, unitNow + 100); // unexpired: untouched
    const swept = devUnit.sweepExpired();
    const remaining = unitDevStore
      .prepare("SELECT device_code_hash, hsat FROM device_grants")
      .all() as Array<{ device_code_hash: string; hsat: string | null }>;
    check(
      "DeviceGrantStore.sweepExpired: raw HSAT dropped past grace, kept inside it; expired pending dropped; live kept",
      swept === 2 &&
        remaining.length === 2 &&
        remaining.some((row) => row.device_code_hash === "aa-kept-in-grace" && row.hsat === "RAW-HSAT-KEPT") &&
        remaining.some((row) => row.device_code_hash === "dd-still-live"),
      `swept=${swept} remaining=${JSON.stringify(remaining)}`,
    );

    // --- v0.6.1: JSON->SQLite migration is per-file transactional (unit) -----------
    // users.json + web_sessions.json + device_grants.json import fine while
    // resources.json is corrupt: the three land in the db (renamed), the
    // corrupt one does not; NO json_import_done flag is set, so the next open
    // retries ONLY the failed file; once fixed, it imports and the flag lands.
    // The pre-v0.6.1 bug: the corrupt file's half-inserted rows stayed AND the
    // done flag went in anyway — the file was never retried.
    const unitMigDir = join(dataDir, "unit-mig");
    mkdirSync(unitMigDir, { recursive: true });
    const unitMigNow = Math.floor(Date.now() / 1000);
    writeFileSync(join(unitMigDir, "users.json"), JSON.stringify({
      version: 1,
      users: [{ id: "u-mig-1", username: "migelena", password: await hashPassword("mig-pass"), createdAt: unitMigNow, grants: {} }],
    }));
    writeFileSync(join(unitMigDir, "web_sessions.json"), JSON.stringify([
      { sid: "mig-sid-1", userId: "u-mig-1", fid: "migelena@cacophony.test", authTime: unitMigNow, createdAt: unitMigNow, expiresAt: unitMigNow + 3600, csrfSecret: "k" },
    ]));
    writeFileSync(join(unitMigDir, "device_grants.json"), JSON.stringify([
      { deviceCodeHash: "mig-hash-1", userCode: "ABCD1234", state: "pending", userId: "", fid: "", hsat: null, interval: 5, nextPollAt: unitMigNow, expiresAt: unitMigNow + 600 },
    ]));
    writeFileSync(join(unitMigDir, "resources.json"), "{not valid json");
    const migStore1 = new Store(unitMigDir);
    migStore1.db.close();
    const migDb1 = new DatabaseSync(join(unitMigDir, "cacophony.db"), { readOnly: true });
    const migCounts1 = {
      users: (migDb1.prepare("SELECT COUNT(*) AS n FROM users").get() as { n: number }).n,
      webSessions: (migDb1.prepare("SELECT COUNT(*) AS n FROM web_sessions").get() as { n: number }).n,
      deviceGrants: (migDb1.prepare("SELECT COUNT(*) AS n FROM device_grants").get() as { n: number }).n,
      resources: (migDb1.prepare("SELECT COUNT(*) AS n FROM resources").get() as { n: number }).n,
      doneFlag: migDb1.prepare("SELECT value FROM meta WHERE key = 'json_import_done'").get() !== undefined,
    };
    migDb1.close();
    check(
      "migration: users/web_sessions/device_grants import while a corrupt resources.json does not (no done flag)",
      migCounts1.users === 1 &&
        migCounts1.webSessions === 1 &&
        migCounts1.deviceGrants === 1 &&
        migCounts1.resources === 0 &&
        !migCounts1.doneFlag &&
        existsSync(join(unitMigDir, "users.json.imported")) &&
        existsSync(join(unitMigDir, "web_sessions.json.imported")) &&
        existsSync(join(unitMigDir, "device_grants.json.imported")) &&
        existsSync(join(unitMigDir, "resources.json")) &&
        !existsSync(join(unitMigDir, "users.json")),
      JSON.stringify(migCounts1),
    );
    // Second open retries only the still-corrupt file; nothing duplicates.
    const migStore2 = new Store(unitMigDir);
    migStore2.db.close();
    const migDb2 = new DatabaseSync(join(unitMigDir, "cacophony.db"), { readOnly: true });
    const migUsersAfterRetry = (migDb2.prepare("SELECT COUNT(*) AS n FROM users").get() as { n: number }).n;
    const migDone2 = migDb2.prepare("SELECT value FROM meta WHERE key = 'json_import_done'").get() !== undefined;
    migDb2.close();
    check(
      "migration: retry after failure re-imports nothing new and the done flag is still withheld",
      migUsersAfterRetry === 1 && !migDone2 && existsSync(join(unitMigDir, "resources.json")),
      `users=${migUsersAfterRetry} done=${migDone2}`,
    );
    // Third open with the file repaired: it imports, and the flag lands.
    writeFileSync(join(unitMigDir, "resources.json"), JSON.stringify([
      { rid: "mig-rid-1", sha256: "00".repeat(32), size: 6, ownerFid: "migelena@cacophony.test", createdAt: unitMigNow, access: { private: false }, contentType: "text/plain" },
    ]));
    const migStore3 = new Store(unitMigDir);
    migStore3.db.close();
    const migDb3 = new DatabaseSync(join(unitMigDir, "cacophony.db"), { readOnly: true });
    const migFinal = {
      users: (migDb3.prepare("SELECT COUNT(*) AS n FROM users").get() as { n: number }).n,
      resources: (migDb3.prepare("SELECT COUNT(*) AS n FROM resources").get() as { n: number }).n,
      done: migDb3.prepare("SELECT value FROM meta WHERE key = 'json_import_done'").get() as { value: string } | undefined,
    };
    migDb3.close();
    check(
      "migration: repaired file imports on the next boot and json_import_done finally lands (no duplicates)",
      migFinal.users === 1 && migFinal.resources === 1 && migFinal.done?.value === "1" && existsSync(join(unitMigDir, "resources.json.imported")),
      JSON.stringify(migFinal),
    );

    console.log(`\nresult: ${passed} passed, ${failed} failed\n`);
    killTree(child);
    if (childRestarted) killTree(childRestarted);
    killTree(child2);
    killTree(child3);
    (stubServer as HttpServer | null)?.close();
    (opServer as HttpServer | null)?.close();
    process.exit(failed > 0 ? 1 : 0);
  } finally {
    killTree(child);
    if (childRestarted) killTree(childRestarted);
    killTree(child2);
    killTree(child3);
    (stubServer as HttpServer | null)?.close();
    (opServer as HttpServer | null)?.close();
    rmSync(dataDir, { recursive: true, force: true });
    rmSync(dataDir2, { recursive: true, force: true });
    rmSync(dataDir3, { recursive: true, force: true });
  }
}

main().catch((error) => {
  console.error("smoke test crashed:", error);
  process.exit(1);
});
