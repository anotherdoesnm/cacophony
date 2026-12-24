<!--
SPDX-FileCopyrightText: 2026 Cacophony contributors

SPDX-License-Identifier: MPL-2.0
-->

# Cacophony v0.10.1 — polyproto-core v1.0-beta.16 conformance audit

Audited against **beta.16** of the polyproto-core specification
(polyproto.org, `docs/protocols/core.md` of the
[polyproto-dot-org](https://codeberg.org/polyphony/polyproto-dot-org) repo as
of 2026-12-22), cross-checked with the polyproto-sdk (codeberg.org/polyphony/
polyproto-sdk @ main). The newest pre-compiled OpenAPI snapshot in
[typespec-openapi](https://codeberg.org/polyphony/typespec-openapi) is still
**beta.13-era** — it lags the prose by three betas, so the prose is the
primary source here, as always. v0.4.0 added the M2 s2s slice (outbound
federation, `POST /session/auth` completion, FSATs) on top of the v0.3.0
audit + the v0.3.1 bugfix round; v0.5.0 added the §6.10 device flow and
v0.5.1 a second review round (anonymous device-flow login, the
`POST /session/auth` SSRF gate + `api` origin pinning, request type
validation, port-aware + validity-clamped federation caches). v0.6.0 adds
the M2 remainder minus SCIM: SQLite metadata storage (`node:sqlite`, with
automatic import of the pre-0.6.0 JSON stores) and **upstream external IdP
mode** (confidential OIDC client toward a third-party OP), plus two hardening
notes from the v0.5.1 review (s2s loopback dev-gated by default, periodic
device-grant sweeper). v0.6.1 hardens the upstream-IdP mode from a third
review round (browser-bound state, enforceable prompt=login/max_age, the
transactional JSON→SQLite migration, the `account bind-upstream` CLI). v0.6.2
fixes that round's regression — the max_age comparisons were second-strict
(auth_time is second-granular), so a login finished one second in the past
failed max_age=0; every comparison now grants a 5 s leeway — and corrects
the upstream auto-provision occupancy check to the localpart actually
chosen. v0.7.0 starts M3 with the §12.2.1 identity-migration redirect slice
(dual confirmation, local key-trial completions, 307s). Every
new behavior is covered by the smoke suite
(now 264 checks, including a full cross-instance key trial, the §6.10 device
flow through to a device ID-Cert, the upstream-IdP browser login, the
§12.2.1 redirect flow across two instances in both confirmation orders, the
§12.5/§12.7 export/import slice and the encrypted-key-matrix boots).

Where the prose spec, the OpenAPI snapshot and the SDK disagree, we follow
**prose > SDK > stale OpenAPI** and note the discrepancy below.

## Legend

- **yes** — implemented and covered by the smoke test
- **partial** — implemented with documented v0 shortcuts
- **no** — not implemented; milestone assignment in brackets

## 3. Identifiers and Namespaces

| Requirement | Status | Notes |
| --- | --- | --- |
| §3.1 FID regex `[a-z0-9._%+-]{1,160}@…(:port)?`, case-insensitive | **yes** | `FID_PATTERN`; FIDs lowercased at the edges. |
| §3.2 session IDs are **PrintableStrings of 1–256 chars, no whitespace, case-insensitive comparisons** (beta.15 said IA5String/1–32) | **yes** | Strict X.680 printable charset minus space enforced in CSR validation and `isValidSessionId`; `uniqueIdentifier` RDN re-encoded as PrintableString in issued certs (openssl asn1parse confirms tag 19); all comparisons (collision, renewal match, revocation) are case-insensitive. **v0.7.2:** the §9.1 supersession UPDATE in `ActorCertStore.invalidateLiveBySession` matches `LOWER(session_id) = LOWER(?)` — a renewal CSR may present the bound session id in another case (accepted via `sameSessionId`), and the old cert must still be invalidated (two live certs per one case-insensitive session id violate §3.2). **Drift:** the SDK still enforces IA5String/1–32 (`types/session_id.rs`) — we follow the prose. |
| §3.3 pDN rules (actor: DC… + uid=FID + CN=localpart + uniqueIdentifier=session id; home server: DC only) | **yes** | OIDs match polyproto-sdk; RDN order preserved from CSR. |
| §3.4 Profile IDs (PID): `@<pid>:fid` syntax, `root` reserved, regex `[a-z0-9._%+-]{1,20}` | **no** [open] | No profile routes exist in the spec's API docs or any implementation yet; no naming collision with "persona" exists — beta.16 uses "profile" throughout. Tracked as an open question, not scheduled. |
| §3.5 extension namespaces | **partial** | Core only; no extension registry yet. |

## 4. Cryptographic Objects and Common Proofs

| Requirement | Status | Notes |
| --- | --- | --- |
| §4.1 ID-CSR / ID-Cert via PKCS#10, claims verified by the home server | **yes** | CSR signature (key possession) verified; pDN fully validated. |
| §4.2 Ed25519 default everywhere | **yes** | Node WebCrypto Ed25519. |
| §4.3 issuer/subject DCs equal and ordered | **yes** | |
| §4.4 server cert CA=true + pathlen=0 + keyCertSign critical; actor cert CA=false/omitted, digitalSignature set, keyCertSign unset | **yes** | Smoke-verified via extension parsing. |
| §4.5 JCS (RFC 8785) for anything signed | **yes** | Challenge strings; smoke re-serializes and compares byte-for-byte. |
| §4.6 challenge strings: JCS `{context, requesting_server, nonce (32–256 printable), expires}` | **yes** | GET /session/auth. |
| §4.6 challenge-protected routes with `X-P2-Challenge-String-Solution` header | **partial** | No route is challenge-protected in cacophony yet, so the header is unexercised; key-trial completion (`POST /session/auth`) is fully implemented via the s2s flow. The transparency registry is served and scoped to the completing actor's FID. |

## 5. Discovery and Communication Conventions

| Requirement | Status | Notes |
| --- | --- | --- |
| §5.2 `/.well-known/polyproto-core` GET `{api, oidc_discovery}`; `oidc_discovery` REQUIRED | **yes** (serving + fetching) | **Drift:** the stale beta.13 OpenAPI well-known snapshot still says `oidc_issuer`; beta.16 prose says `oidc_discovery` — we emit the prose field. The value points at the built-in provider's `/.well-known/openid-configuration` (OIDC Discovery 1.0). v0.4.0 also consumes the same endpoint outbound (`FederationClient.discover`) and enforces §5.2 rule 5 on fetched server ID-Certs: issuer DC components must equal the visible domain, otherwise the foreign server is rejected — smoke-tested with an impersonating stub. v0.5.1: the fetched `api` URL must additionally be an absolute URL whose origin (scheme+host+port) equals the origin the discovery document was served from (the FID's domain, or the explicit dev host override) and must carry no credentials — closing both an http-downgrade and an SSRF redirection vector. Discovery and server-cert caches are keyed by domain **and port**, and every cache window is clamped by the cert's own `notAfter`. |
| §5.2 visible/actual domain name rules | **yes** | `public_base_url` + server cert DCs; smoke checks the idcert/server issuer DCs. |
| §5.3 WebSocket transport (§10 gateway) | **no** [M3] | Event-bus seam in place. |
| §5.4 HTTP/1.1 | **yes** | node httpd. |
| §5.5 IPv4/IPv6 | **partial** | Binds `server.host` / `CACOPHONY_HOST` (0.0.0.0 verified reachable from a non-loopback interface; Dockerfile sets it). |
| §5.7 capabilities endpoint, CapabilityEntry shape | **yes** | `extension {id: "core", version: "1.0.0"}` + relative paths. |

## 6. Authentication, Sessions and Provisioning (M1)

| Requirement | Status | Notes |
| --- | --- | --- |
| §6.1 sentient actors authenticate via OIDC Authorization Code Flow + PKCE | **yes** | `/authorize`, `/login`, `/authorize/consent`, `/token`. Public clients only (`token_endpoint_auth_methods_supported: ["none"]`); PKCE **S256 only** — plain rejected (§6.7's explicit rule). `prompt=none` + stale `max_age` → `login_required` redirect error (OIDC Core §3.1.2.1; regression-tested). |
| §6.1 the WACF: authorization code exchanges initiated by the home server; client software receives an HSAT, not OIDC tokens | **yes** | Both deployments live. Default: the IdP is embedded in cacophony (one process), so the "witnessing" happens at cacophony's own token endpoint — the HSAT is minted only inside `POST /token` after a successful PKCE code exchange, and the pending session record (§6.4.1) is committed before the response. Since v0.6.0 `[auth.upstream_idp]` switches the browser login to the spec's multi-party shape: cacophony is a confidential OIDC client (PKCE S256 + `client_secret_basic`/`post`/`none`) toward an external OP, the ID token is verified against the upstream JWKS (signature incl. RS/PS/ES/EdDSA, iss, aud, exp, iat, nonce-replay, sub), and the account is bound to (iss, sub). The one spec-permitted place where client software handles an ID token directly — the sensitive-action proof (§6.1 tip) — works exactly as written. |
| §6.2 SCIM provisioning; §6.2.1 externalId = `percent(iss)|percent(sub)` | **partial** | No SCIM endpoints yet (M2); accounts live in the `users` table of `data/cacophony.db` (scrypt, 0600, bootstrap admin; upstream-IdP accounts carry no local password and store the (iss, sub) binding — the exact pair §6.2.1's externalId encodes, so the SCIM anchor already exists in the schema). The internal immutable account id exists precisely to become the SCIM/`sub` anchor. **Requirement status:** the beta.16 prose still mandates SCIM 2.0 in the service-provider role for home servers (checked 2026-12-22), but demoting it to optional is proposed in [polyproto-dot-org#235](https://codeberg.org/polyphony/polyproto-dot-org/issues/235) (ava, 2026-09-24: "keep SCIM defined for entities that want it, but not make it a MUST criteria"; PURR/Stage A, open — unmerged). Cacophony's embedded-IdP and upstream-IdP provisioning both follow that direction; the deviation from today's prose MUST stays flagged here until the spec moves. |
| §6.3 OIDC scopes `p2:core:fid:manage[:persist]` | **no** [M2] | No FID self-service yet; localpart changes arrive with SCIM. |
| §6.4 HSATs are opaque tokens issued by the home server | **yes** | 32-byte base64url randoms; one active token per session. |
| §6.4.1 session record fields; pending until initial ID-Cert; committed before token delivery; rejected ID-CSRs don't consume the allowance; revocation synchronous | **yes** | Same wire keys as the beta.13 OpenAPI models; camelCase; `sessionId`/`idCertSerial` null while pending (prose-accurate). |
| §6.5 account creation via OIDC+SCIM | **partial** | Embedded-IdP path: bootstrap admin / pre-seeded users; upstream-IdP path: auto-provision on first login from (iss, sub) + `preferred_username` (`provision = "auto"`, default) or pre-bound accounts only (`provision = "existing"`); no self-service registration (SCIM, M2). |
| §6.6 sensitive actions: 401 `{type: "sensitive_action_required", nonce, max_auth_age: 120}`; nonce 32–64 printable-no-space, unique forever, stored server-side | **yes** | The `sensitive_nonces` table in `data/cacophony.db` keeps every nonce (consumed or not) forever, per §6.6.1; uniqueness checked at issuance. |
| §6.6.2 client behavior: re-auth with `prompt=login`, `max_age=0`, `nonce`, `scope=openid` | **yes** | All four parameters supported and exercised in the smoke test (prompt=login forces re-authentication and refreshes `auth_time`; max_age honored). v0.6.1: in upstream-IdP mode these requirements are actually enforceable — `prompt`/`max_age` are forwarded to the OP on the authorize redirect, the web session stores the UPSTREAM `auth_time` (an OP SSO reuse does not refresh it), the fresh-auth proof cookie is only set for a fresh upstream authentication (≤ 120 s), and a login that was supposed to re-authenticate but did not is refused; `/authorize` re-checks max_age even when the proof cookie is presented. v0.6.2: every max_age comparison (interactive `/authorize`, `prompt=none`, upstream callback) grants a 5 s leeway — `auth_time` is second-granular, so a login completed one second in the past must still satisfy `max_age=0` (regression-tested with a delayed authorize and an upstream callback with `auth_time=now-1`). |
| §6.6.3 validation: signature under JWKS, iss, aud (exactly the client id, additional audiences rejected), sub == session subject, nonce single-use + unexpired + matching, auth_time present and `now − auth_time ≤ max_auth_age`, exp | **yes** | Implemented in full; any failure → 403 (a JSON-null JWT header is a malformed proof → 403, regression-tested); the nonce is consumed before performing the action; failed proofs do **not** burn the nonce. **Deviation:** aud is the *public client's* client_id (the home server and OP are the same process in the embedded deployment — there is no separate "home server's OIDC client ID" toward itself). |
| §6.7 witnessed login: HSAT after exchange; one initial ID-Cert per HSAT; additional issuance = sensitive action; same-key renewal not sensitive | **yes** | Renewal per §9.1. |
| §6.8 foreign server authentication (GET /session/auth → challenge; POST completion → FSAT) | **yes** | GET implemented exactly; POST now completes the full §6.8 flow: outbound fetch + verification of the actor's ID-Cert chain from their home server (§5.2 discovery, §9.6 cache envelopes, §9.7.1 freshness — invalidated and stale-window entries are dropped, fail closed), Ed25519 signature check over the challenge string, FSAT minted (stored hashed) and returned as `{fsat, session}`. Local FIDs still answer 400 (they belong to the witnessed OIDC flow, §6.7). Unreachable home server → 502; verification failure → 403. Foreign actors cannot receive ID-Certs here (403 — spec §6.8/§12: home server's exclusive job). v0.5.1 hardening: every body field is type-validated (non-string `fid` etc. → 400, was a 500), and no outbound request is made unless at least one unexpired, still-unused key trial is outstanding — a POST naming an arbitrary foreign FID without a trial no longer triggers discovery + cert fetches (SSRF-amplifier gate, smoke-verified against a request-counting stub). |
| §6.9 automated actor authentication (bots) | **no** [M3] | Spec §6.9 itself is still a TODO in beta.16 ("long-lived opaque tokens", API undefined). |
| §6.10 input-constrained device authentication ("modeled after RFC 8628") | **yes** | `POST /.p2/core/v1/device/authorize` → `{device_code, user_code, verification_uri, expires_in, interval}`; polling `POST /.p2/core/v1/device/token {device_code}` answers `authorization_pending` / `slow_down` (interval +5 s, permanent for the grant) / `expired_token` / `access_denied` / `{hsat, session}`. The verification_uri (`GET /device`) is the approval page behind the embedded OIDC web login (CSRF + web session); approval mints the HSAT + §4.2.1 pending session, handed out at the next in-interval poll — device_code single-use, user_code 8 unambiguous chars, TTL 10 min (recommended), per-IP brute-force throttle on user_code verification, polling rate-limited per device_code. The device then continues with the §6.7 ID-Cert flow (smoke-tested through to an issued device ID-Cert). Discovery advertises `device_authorization_endpoint` (OIDC Discovery field; the flow deliberately does NOT use the RFC 8628 grant at `/token`). **Shape note:** the prose names the response fields only in the diagram; the success body `{hsat, session}` mirrors our `/token` extension and the §6.8 `{fsat, session}` completion — flagged as a drift watch item, not a prose violation. v0.5.1: the anonymous browser path onto the verification page (`GET /device` → `/login?next=%2Fdevice` → POST → 302 `/device`) is smoke-tested end-to-end (the login form's `next` continuation now accepts `/device`, not only `/authorize`), and approved-but-never-redeemed grants are force-dropped by the sweeper past `expiresAt + 300 s`, bounding the raw HSAT's on-disk lifetime. |
| §6.11 NEW_SESSION visibility event | **no** [M3] | Needs the gateway; the event bus carries `session.created`. |

## 9. Credential Lifecycle and Message Verification

| Requirement | Status | Notes |
| --- | --- | --- |
| §9.1 renewal = same session id + same keying material; not sensitive; no allowance reset | **yes** | SPKI byte-comparison; session id match is case-insensitive per §3.2; since v0.7.2 the supersession of the previous cert is case-insensitive too (regression-tested: renewal with `SESS-HELENA-1` over `sess-helena-1` leaves exactly one live cert). |
| §9.1 actor ID-Cert lifetime SHOULD ≤ 60 days | **yes** | Default `cert_validity_days = 60`. |
| §9.2 early revocation of ID-Certs | **yes** (v0.11.0) | **Cacophony-defined route — NOT a spec-fixed path:** the prose fixes the semantics (revocation is a sensitive action; the actor MAY revoke the ID-Cert of the current session without the sensitive flow; the server MUST revoke the associated session; no CRL/OCSP required) but neither the beta.16 prose nor the beta.13-era OpenAPI snapshot defines a route. Cacophony introduces `DELETE /.p2/core/v1/idcert/{serialNumber}` (decimal serial — the same encoding §4.6 completions and `SessionRecord.idCertSerial` use); flagged here and in the drift list so nobody mistakes it for a spec route. Semantics: revoking any certificate other than the current session's own runs the full §6.6 gate (401 challenge → `X-P2-Sensitive-Solution` → 403 on rejection); revoking the certificate that authenticates the request itself — the sign-out analog — needs no proof; the revocation flips `invalidated_at` (idempotent repeat → 204 again), synchronously revokes every session whose currently-bound certificate is the revoked serial (its HSAT answers 401 immediately; a superseded cert's renewed session survives; an unbound "additional" cert kills none), and the dead certificate immediately fails every proof path — a local §4.6 completion cannot be recorded over it, and `X-P2-core-keytrial` presentations referencing it fail the §12.2.1 redirect and §12.5 export gates (all already required a live, non-invalidated cert). `GET /idcert/actor/{fid}` serves it with `invalidatedAt`, and the `cacheSignature` covers that value (§9.6 revocation detection); everything persists in `actor_certs` and survives restarts. **Foreign caches (§9.6):** a foreign server that cached the CacheableIDCert may keep serving it until its `cacheNotValidAfter` — that is the §9.6 design; the next fetch after window expiry sees `invalidatedAt` and the cacheSignature covering it, and our own outbound cache is additionally clamped by the cert's `notAfter` (v0.5.1). The actor's duty to inform other servers before sending further messages is client-side and out of our reach. The server ID-Cert is not addressable (403 — §9.3 key rotation is operator business); another actor's serial is indistinguishable from an unknown one (404); foreign actors revoke at their home server (403). No CRL, no OCSP — the spec explicitly does not require them. 21 new smoke checks; 289 total. |
| §9.6 CacheableIDCert: `idCertPem`, `invalidatedAt?`, `cacheNotValidBefore/After`, `cacheSignature` | **yes** (issuing + fetching) | Fetched foreign envelopes are verified: cacheSignature under the server key, serial/u64-string rules, window covering "now". Answers are cached until the origin-controlled `cacheNotValidAfter`, clamped by the certificate's own `notAfter` (v0.5.1) so an expired cert cannot be re-served from cache. |
| §9.6 cacheSignature = Ed25519 (hex) over `"{decimalSerial} {nvb} {nva}[ {invalidatedAt}]"`, single U+0020 separators, u64 timestamps as JSON strings | **yes** | Byte-identical to the SDK's `CacheableIdCert::verify` input; smoke verifies with an independent implementation. |
| §9.4/§9.5 message signing/verification states | **n/a** | Client-side concerns; the issued certs are verified by the smoke test itself (chain + extensions). |

## 12. Migrations / RawR

| Requirement | Status | Notes |
| --- | --- | --- |
| §12.6 RawR upload/download with per-resource access properties | **yes** | `rawr.enabled = false` unmounts the routes (spec: non-implementing servers MUST 404). |
| §12.6 RID chosen by client; uniqueness; stable across migration | **yes** | Client-chosen RID; charset-restricted; duplicate handling owner-scoped. |
| §12.6 private resources: allow/denylists with actors and whole instances | **yes** | `public` short-circuits; deny beats allow; bare domains match whole instances; fail-closed. |
| §12.6 ambiguous errors: private indistinguishable from missing | **yes** | One identical 404 for read/info; upload-to-foreign-RID and DELETE of another's resource also answer the ambiguous 404, never DUPLICATE_RID. |
| §12.6 OpenAPI error contract: 403 `UPLOAD_FORBIDDEN`, 409 `DUPLICATE_RID`, 411 `LENGTH_REQUIRED`, 413 `{reason: TOO_LARGE, remainingStorageBytes}`, 414 `{reason: RID_TOO_LONG, charLimit}` | **yes** | |
| §12.6 list (`limit`, `sort`, `previews`), usage `{limit, used}`, info array | **yes** | Previews not generated (omitted); default limit 50. |
| §12.6 prose resource URI `/.p2/core/resource/<rid>` | **yes** | Both spellings mounted. |
| §12.2.1 identity-migration redirects: dual confirmation by source (key trial) and target; 307 for requests about the redirection source until account deletion (then 308 or removal) | **yes** (v0.7.0; hardened v0.7.1) | `POST /migration/redirect` (source leg: HSAT + `X-P2-core-keytrial` completions that this server RECORDED over a live local ID-Cert; target resolved as a valid actor — local certs or outbound s2s §5.2, unreachable → 502) and `POST /redirect/extern` (target leg: the target's session at the source's server — FSAT from the §6.8 flow, or HSAT for a local target); either leg may arrive first; 202 until both sides confirmed. Active redirects answer 307 on `GET /idcert/actor/{source}` with a Location that serves the target actor's certs on the target's home server (discovery-cached api base; since v0.7.1 an unreachable target answers **502**, not 500). `DELETE /migration/redirect` (source removes) and `DELETE /redirect/extern` (target withdraws) drop the record; records persist in the `redirects` table. Local key-trial completions enter the §4.6 transparency registry. **v0.7.1:** the ID-Cert registry and the §4.6 trials/completions persist in cacophony.db (`actor_certs`, `key_trials`, `key_trial_completions`) — a restart no longer wipes them; and every proof path (local completion, `hasValidLocalCert`, the presentation gate) requires a live, UNEXPIRED certificate whose serialNumber matches the presented completion — a superseded renewal or an expired cert is not a proof of key possession. **Deviation:** the prose asks for trials over "all keys with which the actor has sent messages with on this server" — we store no messages, so the set is unknowable; we require a trial over at least one live ID-Cert of the actor. After account deletion the prose allows 308/removal — v0.8.0 implements deletion, and the surviving source redirect answers **308** (see the §12.2 row). |
| §12.2 account deletion: the prose defines no deletion API, only the redirect consequence ("Server A MAY select to either respond with 308 Permanent Redirect, or to remove the redirect entirely") | **yes** (v0.8.0) | `DELETE /.p2/core/v1/account` — always a sensitive action (§6.6: 401 challenge → `prompt=login&max_age=0` → `X-P2-Sensitive-Solution`; 403 on rejected proof). One SQLite transaction removes: the user row (FID localpart freed), all internal sessions (HSATs), all browser web sessions, approved-but-unredeemed device grants, all issued actor ID-Certs, all recorded §4.6 completions (ownerless challenge rows just expire), all owned RawR resources (blob refcounts honored; files unlinked only after COMMIT). Redirects where the deleted actor is the TARGET are dropped ("Redirection targets MUST be valid actors"); where it is the SOURCE, the record survives and a `deleted_accounts` marker flips 307 → **308** (restart-proof; regression-tested). A re-registered FID starts clean — the account-creation hook (shared by the server AND the `account bind-upstream` CLI since v0.8.1; the CLI originally skipped it, leaving a live 308 until first ID-Cert) and the initial-issuance route purge the stale marker + redirect. Cacophony chooses 308 over removal: a deleted source keeps pointing clients at the migrated identity instead of a 404. |
| §12.5/§12.7 data export/import: P2Export tar.gz format; export gated on a key trial, import on a sensitive action | **yes** (v0.9.0; hardened v0.9.1) | `GET /.p2/core/v1/data` (Bearer HSAT + `X-P2-core-keytrial`: server-recorded, unexpired completion over the actor's live ID-Cert — the same gate as the redirect source leg; missing header 401, rejected completion 403) builds the archive synchronously — the OpenAPI's 204+`Retry-After` async variant is deliberately never used (documented). Archive per §12.7: `export<20 digits>-<fid>.tar.gz`; `messages.p2mb` `[]` (no message layer); `rawr/` with one file per owned resource (a known Content-Type appends its extension unless the RID already ends in one); `rawr/access_properties.p2al` as the spec's array-of-single-key-objects keyed by FILE NAME; `certs/` PEMs of all stored ID-Certs; `crypt_certs.p2epk` `[]` (no §9.8 storage). **Fixated choices where prose and API docs diverge:** route paths follow the audited OpenAPI beta.13 (`GET /data`, `POST /migration/data`) — the current typespec composes both under `/migration/data` and prose defers to the API docs; the P2Export body is served/accepted as `application/gzip` (the OpenAPI's placeholder `application/json` schema cannot carry a tarball); the file name in `rawr/` is treated as the resource identifier on the target server — §12.7's example URI includes the `.jxl` extension, so import never strips extensions. `POST /.p2/core/v1/migration/data`: §6.6 sensitive gate (401 challenge → `X-P2-Sensitive-Solution` → 403), all-or-nothing import (validation, §7.3.1 conflicts — own RID + different content 409 `DUPLICATE_RID`, foreign-owned RID ambiguous 404 — and quota resolved before any write; row inserts in one transaction). Re-import idempotent (identical self-owned RIDs skipped). Non-empty `messages.p2mb` → 400 (no message layer; §12.3 re-signing is the message path), non-empty `crypt_certs.p2epk` → 400 (no encrypted-key storage; refusing beats dropping data). Imported `certs/` PEMs are validated but NOT registered as issued certificates — the new home server issues its own; the import semantics of `certs/` are not specified (open question). **v0.9.1 (bugfix round #8, 10 new checks; 256 total):** the tar writer handles names beyond USTAR's 100-byte name field via prefix splits (≤155/≤100) or PAX 'x' `path` records — `rawr/<rid>.<ext>` with RIDs up to `config.rawr.max_rid_chars` (default 128) roundtrips export→import; the reader additionally accepts USTAR prefix, GNU 'L' and PAX 'x'/'g' headers, so archives created by the system tar (gnu/pax/ustar) import; the conflict comparison is hash-only (a 409 DUPLICATE_RID leaves no orphan blob, a ROLLBACK unlinks the blobs the failed import created); `certs/` is validated with a real `X509Certificate` parse; the export response sets `Cache-Control: no-store, private`; imports are bounded by `[migration]` ceilings `import_max_body_bytes` / `import_max_files` / `import_max_unpacked_bytes` (over-cap → 413, `gunzipSync` runs with `maxOutputLength` — gzip bombs bounded); RID length follows `config.rawr.max_rid_chars`, and when an exported max-length RID's appended `.<ext>` pushes the file name past the cap the import strips that one known extension back off (the exact inverse of the export-side append); within the cap the file name stays the RID. **v0.10.1** (bugfix round #9, 4
  new checks; 268 total): the `import_max_body_bytes` cap is enforced BEFORE
  the body is buffered — an honest oversized Content-Length answers 413
  without reading a single body byte, and a lying or absent Content-Length is
  capped mid-stream (the rest of the request body is cancelled, never
  buffered); raw-socket probes that never finish sending prove both paths. |
| §12.1, §12.3, §12.4 re-signing, batches | **no** [M3] | Blocked on a message layer: both are defined over stored messages, which cacophony does not keep yet; the local key-trial completion machinery (v0.7.0) remains the shared foundation. |

## OIDC provider (M1) — endpoint conformance

| Endpoint | Behavior |
| --- | --- |
| `GET /.well-known/openid-configuration` | issuer, authorization/token/userinfo endpoints, jwks_uri, response_types `["code"]`, grants `["authorization_code"]`, EdDSA ID tokens, `["none"]` client auth, `["S256"]` PKCE, scopes openid+profile, claims list. |
| `GET /.well-known/jwks.json` | Single OKP/Ed25519 key (kid, use=sig, alg=EdDSA). |
| `GET /authorize` | OAuth 2.0 Security BCP validation order: client_id/redirect_uri checked against allowlists first (errors for those are 400 pages, never redirects); then response_type/scope/PKCE errors go back via the validated redirect_uri. `prompt=none` → login_required/consent_required. |
| `GET/POST /login` | scrypt account verification (timing-equalized), CSRF (double-submit cookie + field, **re-issued together on every form render — error pages included**), per-IP+username sliding-window rate limit with `Retry-After`, server-side session cookie (HttpOnly, SameSite=Lax, Secure auto-derived from the issuer scheme). Logging in as a different account over a live session destroys the old session and issues a new sid. |
| `POST /authorize/consent` | Session-bound CSRF; grants remembered per (user, client, scopes); prompt=consent re-shows. |
| `POST /token` | One-time codes (TTL, single-use, burned on failed PKCE), PKCE S256 verification, standard OAuth error JSON + `Cache-Control: no-store`; success returns `access_token`, `id_token` (EdDSA JWT: iss/sub/aud/exp/iat/auth_time/nonce/preferred_username/fid) **plus `hsat` + pending `session`** — the polyproto extension carrying the witnessed session. |
| `GET/POST /userinfo` | OP access token or HSAT (the home server is the OP); standard claims. |
| `GET/POST /logout` | CSRF-protected browser-session teardown. |

## Operational hardening (beyond the spec)

- **Server private keys encrypted at rest (v0.10.0; hardened v0.10.1).** `identity.json` and
  `oidc_key.json` are AES-256-GCM envelopes: scrypt (N=16384, r=8, p=1,
  per-file random salt) key derivation, random 12-byte nonce per file, AAD
  bound to the envelope format version and the file name (a ciphertext
  swapped between files fails authentication). Passphrase via
  `CACOPHONY_KEY_PASSPHRASE` or `CACOPHONY_KEY_PASSPHRASE_FILE` (0600; env
  wins when both set); no passphrase in argv, none logged. Fail closed at
  startup: empty/absent passphrase, wrong passphrase, corrupted or tampered
  envelope, permissive passphrase-file mode. A legacy plaintext data dir
  migrates on the first passphrase-bearing boot (atomic temp+fsync+rename,
  0600) with cert/serial/OIDC kid unchanged; explicit dev opt-out
  `CACOPHONY_KEY_PASSPHRASE_UNENCRYPTED=1` (documented, loud warning).
  8 smoke checks (264 total). Nothing the spec defines changes on the wire.
  **v0.10.1:** the envelope's recorded scrypt parameters are now validated
  (n a power of two in [1024, 2^22]; r/p integers in [1, 255]; the
  128*n*r allocation within a 32 MiB cap) and applied exactly as recorded —
  v0.10.0 passed a lowercase `n` to `crypto.scryptSync`, which Node silently
  ignores, so the recorded cost was never used nor checked (it equalled
  Node's default only by accident); invalid parameters are rejected as
  malformed, a valid-but-different rewrite fails GCM authentication, and
  v0.10.0 envelopes read unchanged (4 more smoke checks; 268 total).

## Known spec-drift decisions (prose beta.16 vs SDK vs beta.13-era OpenAPI)

1. `/.well-known/polyproto-core` second field: `oidc_discovery` (prose) vs
   `oidc_issuer` (stale OpenAPI snapshot) — we emit the prose field.
2. Session IDs: PrintableString, 1–256, no whitespace, case-insensitive
   (prose beta.16) vs IA5String 1–32 (SDK) — we follow the prose; the
   issued-cert RDN is a real PrintableString.
3. Initial ID-Cert issuance route: prose §6.7 uses `POST
   /idcert/generate`; the OpenAPI snapshot says `POST /idcert`. Both are
   mounted to the same handler.
4. CacheableIDCert timestamps: JSON strings (prose + SDK u64_json_string) vs
   integer (OpenAPI) — strings.
5. SessionRecord pending state: `sessionId`/`idCertSerial` null while
   pending (prose §6.4.1) — the OpenAPI model does not express it.
6. RID `charLimit`: OpenAPI default 64 vs beta.16 §12.7's own export
   examples exceeding it — we default to 128 and report the value.
7. Embedded IdP (default) vs §6.1's separate-IdP deployment: the client-facing
   contract is preserved; since v0.6.0 the upstream-external-IdP deployment is
   a config switch (`[auth.upstream_idp]`).
8. `sub` = FID for now (mutable localpart) — switches to the stable internal
   account id when SCIM identity mapping (§6.2.1) lands. If
   [polyproto-dot-org#235](https://codeberg.org/polyphony/polyproto-dot-org/issues/235)
   lands instead and SCIM ends up optional, the internal id remains the
   migration anchor either way.
9. Every code exchange (including a sensitive-action flow's own token
   exchange) mints a new HSAT with a fresh initial allowance — §6.7 "a new
   witnessed login establishes a new HSAT-bound session", taken literally.
10. `aud` in sensitive-action proofs = the public client's client_id (see
    §6.6.3 row); arrays (additional audiences) are rejected.
11. Pre-session `GET /login` uses a double-submit CSRF cookie; consent and
    logout use session-bound tokens. OAuth error redirects never happen for
    unvalidated redirect_uri values.
12. Token-endpoint `client_hint` (non-standard, ≤128 chars) lets native
    clients label the session; browsers fall back to User-Agent.
13. Key-trial completion wire shape (M2): the beta.16 prose diagram posts
    `{ signature, federation_id, cert_serial }` without saying where it is
    posted or how the signature is encoded; the beta.13-era OpenAPI models
    `POST /session/auth` with `{ signature, fid, serialNumber }` — we follow
    the OpenAPI keys, accept the 64-byte Ed25519 signature in **hex or
    base64**, and return `{ fsat, session }` mirroring our `/token`
    extension `{ hsat, session }`. The body carries no challenge-string
    reference, so the server identifies the solved challenge by verifying
    the signature against every outstanding, unexpired, still-unused trial —
    trial uniqueness (§4.6) makes exactly one match possible, and replay of a
    completed trial is thereby impossible.
14. §9.2 early revocation route: the prose mandates the semantics but fixes
    no API path (neither the beta.16 prose nor the beta.13-era OpenAPI).
    `DELETE /idcert/{serialNumber}` is a **Cacophony-defined** route — do not
    treat it as a spec route; the semantics implemented on it are exactly
    the spec's.

## Not yet implemented (routes without handlers)

`/abuse`, `/gateway`, `/key/server`,
`/messages*` (re-signing), `/services*`,
`/session/idcert/extern`, `/session/keymaterial*`, SCIM `/scim/v2/*`,
profile routes — milestones M2/M3; see README for the plan. (`/device/authorize`
and `/device/token` are implemented — see the §6.10 row; `/migration/redirect`
and `/redirect/extern` are implemented — see the §12.2.1 row; `/data` and
`/migration/data` are implemented — see the §12.5/§12.7 row; `DELETE
/idcert/{serialNumber}` is implemented — see the §9.2 row.)

stimmgabel (the ecosystem conformance test suite) is not published yet —
`npm run smoke` (289 checks) remains the executable conformance control, plus
`scripts/openssl_check.ts` for DER-level inspection of issued certificates.
The M2 slice is smoke-tested across two live cacophony instances (the actor's
home server issues the real cert; the authenticating server fetches and
verifies it over HTTP). The §6.10 device flow is smoke-tested end-to-end
through to a device-issued ID-Cert.

**Cross-implementation s2s peers, re-checked 2026-12-22:** neither available
implementation can currently act as an s2s test peer.
[sonata](https://codeberg.org/polyphony/sonata) (Rust, official reference) —
targets beta.13-era wire formats; its README route table marks `idcert/server`,
`idcert/actor`, `session/auth` (GET+POST) and `keytrial` as *partial
coverage* as of 2026-12 (up from "not mounted" earlier — moving, but not
usable for a full cross-implementation key trial yet), and it needs a Rust
toolchain + PostgreSQL to build/run at all. [josata](https://codeberg.org/mewi/josata)
(Deno/Elysia, "sonata but scrappy javascript", by mewi) — serves only
`/.well-known/polyproto-core`, a non-spec `/.nonp2/core/v1/idcert` route and
an OIDC *client* flow toward an upstream IdP; it has **no** s2s surface at all
(no server/actor cert serving, no key trials), so it cannot act as an s2s peer
in principle today. Its one useful signal for cacophony: it models the
multi-party deployment (home server as OIDC client toward an external IdP) —
the mode cacophony ships since v0.6.0 (`[auth.upstream_idp]`). Until
sonata's federation routes are complete, the two-instance self-federation
smoke suite remains the only executable s2s conformance control.
