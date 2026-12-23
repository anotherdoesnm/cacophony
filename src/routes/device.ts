// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { Hono } from "hono";
import type { Context } from "hono";
import { createHash, randomBytes } from "node:crypto";
import { getConnInfo } from "@hono/node-server/conninfo";
import type { CacophonyConfig } from "../config.js";
import type { UserStore } from "../auth/accounts.js";
import { WebSessionStore, SESSION_COOKIE } from "../auth/websessions.js";
import type { SessionStore } from "../sessions/store.js";
import type { EventBus } from "../events/bus.js";
import type { SessionRecord } from "../types.js";
import type { Store } from "../storage/db.js";

const CORE_BASE = "/.p2/core/v1";

/** user_code alphabet: unambiguous uppercase (no 0/O, 1/I/L). */
const USER_CODE_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ";
const USER_CODE_LENGTH = 8;

/**
 * A pending input-constrained-device authorization (spec §6.10). The
 * device_code is stored as a sha-256 hash — the server only ever compares
 * hashes, never the raw value. The HSAT is minted at approval time (the
 * actor's browser interaction is the "witness") and handed out exactly once
 * at the next in-interval poll; the grant is then deleted (device_code is
 * single-use).
 */
interface DeviceGrant {
  deviceCodeHash: string;
  userCode: string;
  state: "pending" | "approved" | "denied";
  /** Set at approval: the approving account and actor FID. */
  userId: string;
  fid: string;
  /** Raw HSAT + §4.2.1 pending-session snapshot, returned at the next poll. */
  hsat: string | null;
  session: SessionRecord | null;
  clientHint: string;
  /** Current polling interval in seconds; slow_down increases it by 5. */
  interval: number;
  /** Earliest unix time the device may poll again. */
  nextPollAt: number;
  /** Unix expiry; expired grants answer expired_token and are dropped. */
  expiresAt: number;
}

/**
 * How long an expired grant outlives its own expiry before the sweeper
 * force-drops it. The grace covers polls racing just past expiry (clock skew,
 * in-flight requests — they still get the spec-defined expired_token), and
 * bounds how long an abandoned approved grant keeps its raw HSAT on disk.
 * Overridable via [auth] device_redeem_grace_s (default 300).
 */
const REDEEM_GRACE_S = 300;

export class DeviceGrantStore {
  private readonly db: Store;
  private readonly graceSeconds: number;

  constructor(db: Store, redeemGraceSeconds: number = REDEEM_GRACE_S) {
    this.db = db;
    this.graceSeconds = Math.max(1, redeemGraceSeconds);
    // Restarts must not resurrect already-handed-out (consumed) grants.
    this.db.prepare("DELETE FROM device_grants WHERE state = 'approved' AND hsat IS NULL").run();
  }

  private rowToGrant(row: Record<string, unknown>): DeviceGrant {
    const sessionRaw = row["session"] as string | null;
    return {
      deviceCodeHash: String(row["device_code_hash"]),
      userCode: String(row["user_code"]),
      state: String(row["state"]) as DeviceGrant["state"],
      userId: String(row["user_id"]),
      fid: String(row["fid"]),
      hsat: (row["hsat"] as string | null) ?? null,
      session: sessionRaw !== null ? (JSON.parse(sessionRaw) as SessionRecord) : null,
      clientHint: (row["client_hint"] as string | null) ?? "",
      interval: Number(row["interval"]),
      nextPollAt: Number(row["next_poll_at"]),
      expiresAt: Number(row["expires_at"]),
    };
  }

  /** Account deletion (§12.2, v0.8.0): drop grants approved by the deleting
   * actor before their device redeemed them. Returns the number of removed
   * grants; pending (not-yet-approved) grants carry no fid and stay. */
  deleteForFid(fid: string): number {
    return Number(this.db.prepare("DELETE FROM device_grants WHERE fid = ?").run(fid).changes);
  }

  create(userCode: string, interval: number, ttlSeconds: number, clientHint: string): { deviceCode: string } {
    const deviceCode = randomBytes(32).toString("base64url");
    const now = Math.floor(Date.now() / 1000);
    const hash = createHash("sha256").update(deviceCode).digest("hex");
    this.db
      .prepare(
        `INSERT INTO device_grants (device_code_hash, user_code, state, user_id, fid, hsat, session,
          client_hint, interval, next_poll_at, expires_at)
         VALUES (?, ?, 'pending', '', '', NULL, NULL, ?, ?, ?, ?)`,
      )
      .run(hash, userCode, clientHint, interval, now + interval, now + ttlSeconds);
    return { deviceCode };
  }

  /** Poll: returns the grant plus whether the poll was in-interval. */
  poll(deviceCode: string): { grant: DeviceGrant; tooFast: boolean } | null {
    const hash = createHash("sha256").update(deviceCode).digest("hex");
    const row = this.db.prepare("SELECT * FROM device_grants WHERE device_code_hash = ?").get(hash) as
      | Record<string, unknown>
      | undefined;
    if (row === undefined) return null;
    const grant = this.rowToGrant(row);
    return { grant, tooFast: Math.floor(Date.now() / 1000) < grant.nextPollAt };
  }

  /** slow_down: increase the interval by 5 s (spec §6.10) and push back the slot. */
  slowDown(grant: DeviceGrant): void {
    const now = Math.floor(Date.now() / 1000);
    grant.interval += 5;
    grant.nextPollAt = now + grant.interval;
    this.db
      .prepare("UPDATE device_grants SET interval = ?, next_poll_at = ? WHERE device_code_hash = ?")
      .run(grant.interval, grant.nextPollAt, grant.deviceCodeHash);
  }

  /** Mark a normal (in-interval) poll slot. */
  defer(grant: DeviceGrant): void {
    const now = Math.floor(Date.now() / 1000);
    grant.nextPollAt = now + grant.interval;
    this.db
      .prepare("UPDATE device_grants SET next_poll_at = ? WHERE device_code_hash = ?")
      .run(grant.nextPollAt, grant.deviceCodeHash);
  }

  approve(grant: DeviceGrant, userId: string, fid: string, hsat: string, session: SessionRecord): void {
    grant.state = "approved";
    grant.userId = userId;
    grant.fid = fid;
    grant.hsat = hsat;
    grant.session = session;
    this.db
      .prepare(
        `UPDATE device_grants SET state = 'approved', user_id = ?, fid = ?, hsat = ?, session = ? WHERE device_code_hash = ?`,
      )
      .run(userId, fid, hsat, JSON.stringify(session), grant.deviceCodeHash);
  }

  deny(grant: DeviceGrant): void {
    grant.state = "denied";
    this.db
      .prepare("UPDATE device_grants SET state = 'denied' WHERE device_code_hash = ?")
      .run(grant.deviceCodeHash);
  }

  /** Hand out the HSAT exactly once, then consume the grant. */
  redeem(grant: DeviceGrant): { hsat: string; session: SessionRecord } {
    const result = { hsat: grant.hsat!, session: grant.session! };
    this.db.prepare("DELETE FROM device_grants WHERE device_code_hash = ?").run(grant.deviceCodeHash);
    return result;
  }

  drop(grant: DeviceGrant): void {
    this.db.prepare("DELETE FROM device_grants WHERE device_code_hash = ?").run(grant.deviceCodeHash);
  }

  findByUserCode(userCode: string): DeviceGrant | null {
    const now = Math.floor(Date.now() / 1000);
    const rows = this.db
      .prepare(
        "SELECT * FROM device_grants WHERE user_code = ? AND state = 'pending' AND expires_at > ?",
      )
      .all(userCode, now) as Array<Record<string, unknown>>;
    return rows.length > 0 ? this.rowToGrant(rows[0]!) : null;
  }

  /** Expose persisted grants (used by tests/verification). */
  listAll(): DeviceGrant[] {
    const rows = this.db.prepare("SELECT * FROM device_grants").all() as Array<Record<string, unknown>>;
    return rows.map((row) => this.rowToGrant(row));
  }

  /**
   * Sweeper: expired grants are dropped only past expiry + grace (the grace
   * keeps the spec-defined answers available to polls racing just past
   * expiry) — and it bounds how long an abandoned approved grant keeps its
   * raw HSAT on disk (approved-with-HSAT and plain expired grants alike).
   *
   * v0.6.0: runs on a timer (auth.device_sweep_interval_s) in addition to
   * piggybacking on /device/authorize, so an abandoned approved grant does
   * not wait for unrelated traffic before its HSAT is dropped.
   */
  sweepExpired(): number {
    const now = Math.floor(Date.now() / 1000);
    const result = this.db
      .prepare("DELETE FROM device_grants WHERE expires_at + ? <= ?")
      .run(this.graceSeconds, now);
    return Number(result.changes);
  }
}

/** Per-IP throttle for user_code verification attempts (spec §6.10: user_code MUST be rate-limited against brute-force enumeration). */
class UserCodeRateLimiter {
  private attempts = new Map<string, { count: number; windowEnd: number }>();

  constructor(private max: number, private windowSeconds: number) {}

  retryAfterMs(ip: string): number {
    const now = Date.now();
    const entry = this.attempts.get(ip);
    if (!entry) return 0;
    if (entry.windowEnd <= now) return 0;
    if (entry.count >= this.max) return entry.windowEnd - now;
    return 0;
  }

  recordMiss(ip: string): void {
    const now = Date.now();
    const entry = this.attempts.get(ip);
    if (!entry || entry.windowEnd <= now) {
      this.attempts.set(ip, { count: 1, windowEnd: now + this.windowSeconds * 1000 });
      return;
    }
    entry.count += 1;
  }

  reset(ip: string): void {
    this.attempts.delete(ip);
  }
}

interface DeviceDependencies {
  config: CacophonyConfig;
  users: UserStore;
  webSessions: WebSessionStore;
  sessions: SessionStore;
  events: EventBus;
  grants: DeviceGrantStore;
}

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
  for (const pair of (header ?? "").split(";")) {
    const eq = pair.indexOf("=");
    if (eq <= 0) continue;
    out[pair.slice(0, eq).trim()] = pair.slice(eq + 1).trim();
  }
  return out;
}

function clientIp(c: Context): string {
  return getConnInfo(c)?.remote?.address ?? "unknown";
}

function page(title: string, body: string): string {
  return `<!doctype html><html><head><meta charset="utf-8"><title>${escapeHtml(title)}</title>` +
    `<style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem}` +
    `h1{font-size:1.4rem}code{background:#f2f2f2;padding:.1rem .3rem}` +
    `.error{color:#b00020}form{margin:1rem 0}input{font:inherit;padding:.4rem}` +
    `button{font:inherit;padding:.5rem 1.2rem;margin-right:.8rem}</style></head><body>${body}</body></html>`;
}

/**
 * Input-constrained device authentication (spec §6.10, modeled after
 * RFC 8628 but deliberately custom):
 *
 *   POST /.p2/core/v1/device/authorize  — device starts the flow
 *   POST /.p2/core/v1/device/token      — device polls { device_code }:
 *     authorization_pending | slow_down (+5 s) | expired_token |
 *     access_denied | { hsat, session }
 *   GET  /device                       — verification_uri: the actor signs in
 *                                        (embedded OIDC web login) and
 *                                        approves or denies the user_code
 *   POST /device/approve               — the approval form (CSRF, web session)
 *
 * Approval mints the HSAT + pending session (spec §4.2.1) — the §6.10 flow
 * ends where §6.7 begins: the device proceeds to POST /idcert/generate with
 * the HSAT like any other client. In this embedded deployment the home server
 * is also the IdP, so the "authorization code exchange (confidential client)"
 * of the spec's diagram happens in-process: the actor's authenticated,
 * CSRF-protected approval form IS the witnessed exchange.
 */
export function deviceRoute(deps: DeviceDependencies): Hono {
  const { config, users, webSessions, sessions, events, grants } = deps;
  const route = new Hono();
  const verificationUri = `${config.server.public_base_url}/device`;
  const codeLimiter = new UserCodeRateLimiter(10, 15 * 60);

  // --- device authorization endpoint ------------------------------------------
  route.post(`${CORE_BASE}/device/authorize`, async (c) => {
    const body = (await c.req.json().catch(() => null)) as
      | { client_id?: string; scope?: string; client_hint?: string }
      | null;
    if (!body?.client_id) {
      return c.json({ error: "invalid_request", error_description: "client_id is required" }, 400);
    }
    if (!config.oidc.client_ids.includes(body.client_id)) {
      return c.json({ error: "invalid_client" }, 401);
    }

    const userCode = Array.from(
      { length: USER_CODE_LENGTH },
      () => USER_CODE_ALPHABET[randomBytes(1)[0]! % USER_CODE_ALPHABET.length],
    ).join("");

    const clientHint = (
      (typeof body.client_hint === "string" && body.client_hint.length > 0 && body.client_hint) ||
      c.req.header("User-Agent") ||
      "input-constrained device"
    ).slice(0, 128);

    const ttl = config.auth.device_user_code_ttl_s;
    // Cheap sweeper piggybacked on grant creation: expired pending grants go.
    grants.sweepExpired();
    const { deviceCode } = grants.create(userCode, config.auth.device_poll_interval_s, ttl, clientHint);
    events.publish({ kind: "device.grant.requested", clientId: body.client_id });

    // The spec's response set (§6.10 diagram): device_code, user_code,
    // verification_uri, expires_in, interval.
    return c.json(
      {
        device_code: deviceCode,
        user_code: userCode,
        verification_uri: verificationUri,
        expires_in: ttl,
        interval: config.auth.device_poll_interval_s,
      },
      { status: 200, headers: { "Cache-Control": "no-store", Pragma: "no-cache" } },
    );
  });

  // --- device token polling endpoint -------------------------------------------
  route.post(`${CORE_BASE}/device/token`, async (c) => {
    c.header("Cache-Control", "no-store");
    c.header("Pragma", "no-cache");
    // The spec body is JSON { device_code }; accept form-encoded too so
    // RFC-8628-shaped clients are not rejected over spelling.
    let deviceCode: string | undefined;
    const contentType = c.req.header("Content-Type") ?? "";
    if (contentType.includes("application/json")) {
      const body = (await c.req.json().catch(() => null)) as { device_code?: string } | null;
      deviceCode = body?.device_code;
    } else {
      const form = (await c.req.parseBody().catch(() => null)) as Record<string, string> | null;
      deviceCode = form?.["device_code"];
    }
    if (!deviceCode) {
      return c.json({ error: "invalid_request", error_description: "device_code is required" }, 400);
    }

    const result = grants.poll(deviceCode);
    if (!result) {
      return c.json({ error: "invalid_grant", error_description: "device_code is unknown, consumed or expired" }, 400);
    }
    const { grant, tooFast } = result;
    const now = nowSec();

    // Polling MUST be rate-limited per device_code (spec §6.10).
    if (tooFast) {
      grants.slowDown(grant);
      return c.json({ error: "slow_down" }, 400);
    }

    if (grant.expiresAt <= now) {
      grants.drop(grant);
      return c.json({ error: "expired_token" }, 400);
    }

    if (grant.state === "denied") {
      grants.drop(grant);
      return c.json({ error: "access_denied" }, 400);
    }

    if (grant.state === "pending") {
      grants.defer(grant);
      return c.json({ error: "authorization_pending" }, 400);
    }

    // Approved: hand out the HSAT exactly once (device_code is single-use).
    const { hsat, session } = grants.redeem(grant);
    events.publish({ kind: "device.token.issued", fid: grant.fid, clientId: "device" });
    return c.json({ hsat, session }, 200);
  });

  // --- verification_uri (human page) ----------------------------------------------
  route.get("/device", (c) => {
    const sid = parseCookies(c.req.header("Cookie"))[SESSION_COOKIE];
    const webSession = webSessions.get(sid);
    if (!sid || !webSession) {
      // The actor authenticates via the embedded OIDC web login (spec §6.10:
      // "authenticate via OIDC"), then returns here.
      return c.redirect(`/login?next=${encodeURIComponent("/device")}`);
    }
    const csrf = webSessions.csrfToken(sid);
    return c.html(
      page(
        "Device login",
        `<h1>Approve device login</h1>
         <p>A device is asking to sign in to <code>${escapeHtml(config.server.domain)}</code>.
            Enter the code shown on that device:</p>
         <form method="post" action="/device/approve">
           <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
           <input name="user_code" autocomplete="off" autocapitalize="characters" placeholder="Device code">
           <button type="submit" name="decision" value="approve">Approve</button>
           <button type="submit" name="decision" value="deny" formnovalidate>Deny</button>
         </form>
         <p class="error">${escapeHtml(c.req.query("error") ?? "")}</p>`,
      ),
    );
  });

  // --- approval form ----------------------------------------------------------------
  route.post("/device/approve", async (c) => {
    const form = (await c.req.parseBody().catch(() => null)) as Record<string, string | undefined> | null;
    if (!form) {
      return c.html(page("Bad request", `<h1>Bad request</h1>`), 400);
    }
    const sid = parseCookies(c.req.header("Cookie"))[SESSION_COOKIE];
    const webSession = webSessions.get(sid);
    if (!sid || !webSession) {
      return c.html(page("Session required", `<h1>Session required</h1><p>Please sign in first.</p>`), 401);
    }
    if (!webSessions.verifyCsrf(sid, form["csrf"] ?? "")) {
      return c.html(page("Bad request", `<h1>Bad request</h1><p>CSRF token mismatch.</p>`), 403);
    }

    const ip = clientIp(c);
    const retryAfterMs = codeLimiter.retryAfterMs(ip);
    if (retryAfterMs > 0) {
      c.header("Retry-After", String(Math.ceil(retryAfterMs / 1000)));
      return c.html(
        page("Too many attempts", `<h1>Too many attempts</h1><p class="error">Too many wrong codes. Try again later.</p>`),
        429,
      );
    }

    const userCode = (form["user_code"] ?? "").trim().toUpperCase();
    const grant = grants.findByUserCode(userCode);
    if (!grant) {
      // Count only misses toward brute-force throttling.
      codeLimiter.recordMiss(ip);
      return c.redirect(
        `/device?error=${encodeURIComponent("Unknown, expired or already-used code.")}`,
      );
    }

    const user = users.findById(webSession.userId);
    if (!user) {
      return c.html(page("Unknown account", `<h1>Unknown account</h1><p>Please sign in again.</p>`), 401);
    }

    if (form["decision"] !== "approve") {
      grants.deny(grant);
      events.publish({ kind: "device.grant.denied", fid: webSession.fid });
      return c.html(
        page("Denied", `<h1>Denied</h1><p>The device login request was denied. The device will receive <code>access_denied</code>.</p>`),
        200,
      );
    }

    // Approval = the witnessed exchange of the embedded deployment: mint the
    // HSAT + pending session (spec §4.2.1) now; the device receives it at the
    // next in-interval poll and continues with the §6.7 ID-Cert flow.
    const fid = users.fid(user, config.server.domain);
    const { token: hsat, record } = sessions.createSession(fid, grant.clientHint);
    grants.approve(grant, user.id, fid, hsat, record);
    events.publish({ kind: "device.grant.approved", fid });
    return c.html(
      page(
        "Approved",
        `<h1>Approved</h1><p>Device login approved for <code>${escapeHtml(fid)}</code>.
          The device will pick up its session on the next poll.</p>`,
      ),
      200,
    );
  });

  return route;
}
