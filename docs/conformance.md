<!--
SPDX-FileCopyrightText: 2026 Cacophony contributors

SPDX-License-Identifier: MPL-2.0
-->

# Cacophony v0.2.0 — polyproto-core v1.0-beta.15 conformance audit

Audited against the **final state of beta.15** of the polyproto-core
specification (polyproto-dot-org commit `a407d6eea2ac`, 2026-11-06 — the last
commit carrying `Version: v1.0-beta.15`), cross-checked with the
polyproto-sdk (codeberg.org/polyphony/polyproto-sdk @ main) as the reference
implementation and the beta.15-era OpenAPI snapshot
(typespec-openapi commit `d6bd0247d3d5`, 2026-10-28).

Where the prose spec, the OpenAPI snapshot and the SDK disagree, we follow
**prose > SDK > stale OpenAPI** and note the discrepancy below.

## Legend

- **yes** — implemented and covered by the smoke test
- **partial** — implemented with documented v0 shortcuts
- **no** — not implemented; milestone assignment in brackets

## 3. APIs and underlying communication protocols

| Requirement | Status | Notes |
| --- | --- | --- |
| §3.1 `/.well-known/polyproto-core` GET, JSON `{api, oidc_discovery}` | **yes** | Prose renamed the second field from `oidc_issuer` (beta.13 OpenAPI) to `oidc_discovery`; we follow the prose. `api` is built from `server.public_base_url` ("actual domain name") with the trailing slash. |
| §3.1 issuer DCs of `idcert/server` cert equal visible domain | **yes** | Server DN is DC-only, labels = configured domain in order. |
| §3.3 HTTP/1.1 minimum | **yes** | node HTTP server. |
| §3.4 IPv4 and IPv6 capable | **partial** | Node httpd binds as configured; v0 docs recommend a reverse proxy for production dual-stack. |
| §3.6 Capabilities endpoint, CapabilityEntry shape | **yes** | `extension {id: "core", version: "1.0.0"}` (semver) + relative endpoint paths. |
| §3.7 OIDC Authorization Code Flow (+PKCE for public clients), HSAT issued after witnessing the exchange | **no** [M1] | v0 dev login mints HSAT stand-ins instead; flow shape (pending session → one initial ID-Cert) already beta.15-accurate. |
| §3.8 SCIM provisioning | **no** [M2] | Account lifecycle currently implicit via dev login. |
| §3.9 JCS (RFC 8785) for signed JSON | **yes** | Challenge strings are JCS-serialized (sorted keys, no whitespace); smoke test re-serializes and compares byte-for-byte. |

## 4. Federated identity

| Requirement | Status | Notes |
| --- | --- | --- |
| §4.2.1 persistent session records committed before token delivery | **yes** | sessions.json written before the dev login response. |
| §4.2.1 record fields: session_id, id_cert_serial, issued_at, last_seen_at, client_hint (≤128), initial_id_cert_issued | **yes** | Wire keys camelCase per OpenAPI models; `sessionId`/`idCertSerial` are `null` while pending (prose-accurate; the OpenAPI snapshot does not model pending sessions yet). |
| §4.2.1 session_id comes from the ID-Cert `uniqueIdentifier`, bound atomically with allowance consumption | **yes** | `bindInitialCert()` consumes the one-time allowance and binds CSR session id + serial in one step. |
| §4.2.1 rejected ID-CSR must not consume the allowance | **yes** | CSR validation happens before binding; failures leave the allowance untouched. |
| §4.2.1 GET own sessions; only own sessions returned | **yes** | |
| §4.2.1 revocation synchronously invalidates the token | **yes** | |
| §4.2.1 Actor Certificate Invalidation gateway event (opcode 4) on revocation | **no** [M2] | Requires the gateway; EventBus emits internally. |
| §4.2.2.1 foreign-server authentication: GET /session/auth issues challenge, POST exchanges signed trial for token | **partial** | GET implemented exactly (JCS challenge, `KeyTrial {trial, expires}` with u64-as-string). POST rejects local FIDs (400) and defers foreign verification (501) until outbound s2s cert fetching exists [M2]. |
| §4.2.2.2 witnessed login for OIDC public clients (PKCE S256, HSAT, one initial ID-Cert per HSAT) | **partial** | Dev login replaces the OIDC leg [M1]; HSAT → exactly one initial ID-Cert, then the sensitive-action gate, is implemented. |
| §4.2.2.3 OIDC+SCIM account registration | **no** [M2] | |
| §4.2.2.4 bot/automated token auth | **no** [M3] | |
| §4.2.2.5 custom device authorization flow (`/device/authorize`, `/device/token`) | **no** [M2] | |
| §4.3.1 sensitive actions: 401 `{type: "sensitive_action_required", nonce (32-64 ASCII printable, no space), max_auth_age: 120}` | **yes** | Additional ID-Cert issuance after allowance consumption answers this challenge. |
| §4.3.2/§4.3.3 `X-P2-Sensitive-Solution` ID token validation (iss/aud/sub/nonce/auth_time/exp, single-use nonce) | **no** [M1] | Needs the upstream IdP JWKS; v0 answers 403 to any presented proof, per §4.3.3's failure rule. |
| §4.4 challenge strings: JCS `{context: "polyproto.core.v1.keytrial", requesting_server, nonce (32-256 printable), expires}` | **yes** | GET /session/auth. |
| §4.4 transparency registry GET /keytrial/{fid} (completed + expired trials only) | **partial** | Registered trials are tracked and served (204/200); completions can only arrive once POST /session/auth is fully implemented. |

## 5. Federation IDs

| Requirement | Status | Notes |
| --- | --- | --- |
| §5 FID regex `[a-z0-9._%+-]{1,160}@…(:port)?`, case-insensitive | **yes** | `FID_PATTERN` matches the OpenAPI `FederationID` schema; FIDs lowercased at the edges. |

## 6. Cryptography and ID-Certs

| Requirement | Status | Notes |
| --- | --- | --- |
| §6.1.1 X.509 v3, issuer/subject pDN, DCs equal and ordered | **yes** | |
| §6.1.1.1 actor pDN: uid = full FID, CN = localpart, uniqueIdentifier = session id; server pDN: DC only | **yes** | OIDs match polyproto-sdk (`0.9.2342.19200300.100.1.1`, `2.5.4.3`, `0.9.2342.19200300.100.1.44`, DC `…1.25`); RDN order [DC…, uid, CN, uniqueIdentifier] matches the SDK's `TryFrom<ActorDN> for RdnSequence`. |
| §6.1.1.2 server cert: CA=true, pathlen=0, keyCertSign, critical | **yes** | Smoke-verified via extension parsing. |
| §6.1.1.2 actor cert: CA=false/omitted, keyCertSign unset, digitalSignature (or contentCommitment) set, critical | **yes** | |
| §6.1.1.3 session ids: IA5String, 1-32 chars, unique per actor while in use, no silent override | **yes** | Validated on issuance; live-cert collision rejected with 400; renewal supersedes the session's previous certs (invalidatedAt set). |
| §6.1.3 renewal = same session id + same keying material, HSAT's own session only, not sensitive, no allowance reset | **yes** | SPKI byte-comparison against the currently bound certificate; mismatching session id or key → 400. |
| §6.1.3 actor ID-Cert lifetime SHOULD ≤ 60 days | **yes** | Default `cert_validity_days = 60`. |
| §6.1.4 CacheableIDCert responses (idCertPem, invalidatedAt?, cacheNotValidBefore/After, cacheSignature) | **yes** | |
| §6.1.4 cacheSignature = Ed25519 over `"{serial} {cacheNotValidBefore} {cacheNotValidAfter}[ {invalidatedAt}]"`, hex-encoded | **yes** | Serial as decimal, single U+0020 separators, no leading/trailing space — byte-identical to the SDK's `CacheableIdCert::verify` input; smoke test verifies with an independent implementation. |
| §6.1.4 timestamps as JSON strings of u64 | **yes** | Prose table says JSON type String; SDK uses `u64_json_string`. The beta.13 OpenAPI snapshot says integer — we follow prose + SDK and note the drift. |
| §6.4 cache TTL within recommended 1-12 h | **yes** | 6 h validity window per cache entry. |
| §6.5 Ed25519 for signing and ID-Certs | **yes** | |

## 7. Migrations / RawR

| Requirement | Status | Notes |
| --- | --- | --- |
| §7.3.1 RawR upload/download with per-resource access properties | **yes** | `config.rawr.enabled = false` unmounts all RawR routes (spec: non-implementing servers MUST 404). |
| §7.3.1 RID chosen by client; uniqueness; stable across migration | **yes** | Client-chosen RID; charset-restricted; duplicate handling owner-scoped. |
| §7.3.1 private resources: access via allow-/denylists, actors and whole instances | **yes** | `public=true` short-circuits lists (OpenAPI semantics); deny beats allow; bare domains match whole instances; fail-closed. |
| §7.3.1 ambiguous errors: private resources indistinguishable from missing ones | **yes** | One identical 404 body for read/info; upload to a foreign-owned RID and DELETE of another's resource also answer ambiguous 404, never DUPLICATE_RID. |
| §7.3.1 OpenAPI error contract: 403 `UPLOAD_FORBIDDEN` (text/plain), 409 `DUPLICATE_RID` (text/plain), 411 `LENGTH_REQUIRED` (text/plain), 413 `{reason: TOO_LARGE, remainingStorageBytes}`, 414 `{reason: RID_TOO_LONG, charLimit}` | **yes** | 403 for foreign-FID uploads; honest Content-Length mismatches answer 400. |
| §7.3.1 list (`limit`, `sort`: SizeAsc/SizeDesc/NewestFirst/OldestFirst, `previews`), usage `{limit, used}`, info array | **yes** | Previews are not generated (omitted); default limit 50. |
| §7.3.1 prose resource URI `/.p2/core/resource/<rid>` without version segment | **yes** | Same handlers mounted under both `/.p2/core/v1/resource/` and `/.p2/core/resource/`. |
| §7.3.2 export/import format (`export…-<fid>.tar.gz`, messages.p2mb, rawr/, access_properties.p2al, certs/, crypt_certs.p2epk) via GET /data + POST /migration/data | **no** [M3] | |
| §7.1/§7.2 migration redirects, re-signing | **no** [M3] | |

## Not yet implemented (routes from the OpenAPI without v0 handlers)

`/abuse`, `/data` (export), `/device/authorize`, `/device/token`, `/gateway`,
`/key/server`, `/messages*` (re-signing), `/migration/*`, `/redirect/extern`,
`/services*`, `/session/idcert/extern`, `/session/keymaterial*` — milestones
M1-M3; see README for the milestone plan.

## Known spec-drift decisions (prose beta.15 vs beta.13-era OpenAPI snapshot)

1. `/.well-known/polyproto-core` second field: `oidc_discovery` (prose) — we
   emit that; `oidc_issuer` is the beta.13 spelling.
2. Initial ID-Cert issuance route: prose §4.2.2.2 says
   `POST /.p2/core/v1/idcert/generate`; OpenAPI says `POST /idcert`. Both are
   mounted to the same handler.
3. CacheableIDCert timestamps: JSON strings (prose + SDK) vs integer (OpenAPI).
   We emit strings; the SDK's `u64_json_string` helper parses them correctly.
4. SessionRecord pending state: `sessionId`/`idCertSerial` are `null` until the
   initial ID-Cert is bound (prose §4.2.1); the OpenAPI model does not express
   this yet (required, non-null).
5. RID `charLimit`: the OpenAPI default is 64, but beta.15 §7.3.2's own export
   example (`<64-hex>.jxl`) implies longer RIDs; v0 defaults to 128 and reports
   the configured value in 414 responses.
