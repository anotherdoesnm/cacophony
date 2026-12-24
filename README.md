<!--
SPDX-FileCopyrightText: 2026 Cacophony contributors

SPDX-License-Identifier: MPL-2.0
-->

# cacophony

An independent, vibe-coded **polyproto-core home server** in TypeScript — with a
**built-in OIDC provider** running the **Witnessed Authorization Code Flow**
(M1 done), working **RawR** (content-addressed resources with per-resource
ACLs), working **outbound s2s federation** (M2 slice: foreign actor
key-trial authentication over the wire), the **input-constrained device
flow** (§6.10, “modeled after RFC 8628”), **SQLite metadata storage** and an
**upstream external IdP mode** (confidential OIDC client toward a third-party
OP) — none of which existing implementations ship yet (sonata has parts on the
roadmap; josata targets the same spec).

The name: polyphony is many voices agreeing; cacophony is your own noise in
the mix. Your home, your rules, your noise.

> **Status: v0.10.1, milestone M1 done (+ nine bugfix rounds) + the M2 slices +
> the first three M3 slices (§12.2.1 identity migration redirects, §12.2
> account deletion, §12.5/§12.7 data export/import) + server private keys
> encrypted at rest: outbound s2s federation,
> device authorization flow, SQLite metadata, upstream external IdP mode.** Multi-account capable but still single-tenant
> oriented, not audited, spec is a beta and will change. Do not feed it your
> production identity yet.

## What works (and what does not)

Target: **polyproto-core v1.0-beta.16** (prose, polyproto.org as of
2026-12), cross-checked against the polyproto-sdk reference implementation
where it has caught up (the newest OpenAPI snapshot in typespec-openapi is
still beta.13-era). The full requirement-by-requirement audit lives in
[docs/conformance.md](docs/conformance.md); this table is the short form:

| Area | Feature | Status |
| --- | --- | --- |
| Discovery | `GET /.well-known/polyproto-core` (`api` + `oidc_discovery`, §5.2) | ✓ |
| Discovery | `GET /.p2/core/v1/capabilities` (core entry, semver version) | ✓ |
| Discovery | `GET /.p2/core/v1/contact` | ✓ |
| **M1: IdP** | `GET /.well-known/openid-configuration` + `GET /.well-known/jwks.json` (Ed25519, OKP, kid) | ✓ |
| **M1: IdP** | `GET /authorize` — Authorization Code + PKCE **S256 only** (plain rejected), public clients, `prompt`/`max_age` honored (incl. `prompt=none` + stale `max_age` → `login_required` redirect error) | ✓ |
| **M1: IdP** | Login/consent HTML with server-side sessions, scrypt passwords, CSRF (double-submit + session-bound, rotated on every form render), login rate limiting | ✓ |
| **M1: WACF** | `POST /token` — one-time code exchange; **HSAT minted only after a successful witnessed exchange** (§6.1/§6.7); `id_token` (EdDSA), `access_token`, plus `hsat` + pending `session` | ✓ |
| **M1: WACF** | `GET/POST /userinfo` (OP token or HSAT), `GET/POST /logout` | ✓ |
| **M1** | Accounts in `data/cacophony.db` (SQLite `users` table, scrypt-hashed, 0600), bootstrap admin, consent memory per client | ✓ |
| **M1** | **Sensitive actions** (§6.6): 401 `{type, nonce, max_auth_age}` challenge → `X-P2-Sensitive-Solution` ID-token validation (signature, iss, aud, sub, nonce single-use + TTL + session-bound, auth_time ≤ max_auth_age, exp) → 403 on any failure | ✓ |
| Certificates | Server identity: Ed25519 root key + self-signed server ID-Cert (CA=true, pathlen=0, keyCertSign, critical), persisted | ✓ |
| Certificates | `POST /idcert` and `POST /idcert/generate` — actor ID-Cert from PKCS#10 CSR; pDN validated (uid = FID, CN = localpart, DC = domain, uniqueIdentifier = session id as **PrintableString**, §3.2); session ids 1–256 chars, no whitespace, **case-insensitive** comparisons | ✓ |
| Certificates | One initial ID-Cert per HSAT; second issuance = sensitive action (§6.6); `X-P2-Sensitive-Solution` proofs fully validated | ✓ |
| Certificates | Renewal `PUT /idcert` — same session id + same keying material enforced, superseded certs get `invalidatedAt` (§9.1) | ✓ |
| Certificates | **§9.2 early revocation** `DELETE /idcert/{serialNumber}` (Cacophony-defined route — the spec fixes no path): sensitive action (§6.6) with the current-session exemption (sign-out analog); the linked session dies synchronously; the revoked cert fails key-trial/proof/export/redirect gates; `invalidatedAt` + `cacheSignature` (§9.6); idempotent, restart-proof; no CRL/OCSP | ✓ |
| Certificates | `GET /idcert/server`, `GET /idcert/actor/{fid}` as `CacheableIDCert` with spec-exact `cacheSignature` (§9.6) and u64-as-string timestamps | ✓ |
| Sessions | Pending session records: `sessionId`/`idCertSerial` null until first cert binds them from the CSR (§6.4.1) | ✓ |
| Sessions | `GET /sessions`, `DELETE /session`, `DELETE /session/{sessionId}` | ✓ |
| Sessions | Key trials: `GET /session/auth` issues JCS challenge strings (§4.6), transparency registry `GET /keytrial/{fid}` | ✓ |
| Sessions | **`POST /session/auth` completion for foreign actors: outbound s2s cert fetch + verify → FSAT** (§6.8) | ✓ |
| Sessions | Foreign sessions: FSATs stored **hashed**, one active token per session (§6.4), listed/revoked like home sessions | ✓ |
| Sessions | **Dev login** `POST /.p2/dev/login` | ✓ behind `CACOPHONY_DEV_LOGIN=1`, **off by default (404)** |
| Sessions | SCIM provisioning — prose beta.16 still says MUST, but demotion to optional is proposed ([polyproto-dot-org#235](https://codeberg.org/polyphony/polyproto-dot-org/issues/235), Stage A, unmerged); embedded-IdP accounts until the spec moves | ✗ [M2] |
| Sessions | **Input-constrained device flow** (§6.10): `POST /device/authorize` → codes; polling `POST /device/token` (`authorization_pending`/`slow_down`/`expired_token`/`access_denied`/HSAT); approval page on the verification_uri behind the OIDC web login; single-use device_code, brute-force-throttled user_code | ✓ |
| Sessions | **Upstream external IdP mode** (M2): `[auth.upstream_idp]` — home server as a confidential OIDC client (PKCE S256, `client_secret_basic`/`post`/`none`) toward a third-party OP; ID-token verification against the upstream JWKS (RS/PS/ES/EdDSA), (iss, sub) account binding with `preferred_username` localpart + auto-provision, embedded password login disabled | ✓ |
| Sessions | Bots (§6.9 — spec TODO upstream) | ✗ (M3) |
| RawR | `POST /resource/{rid}` — upload, client-chosen RID (charLimit configurable, 414 `RID_TOO_LONG`), required Content-Length (411), quota (413 `TOO_LARGE` + `remainingStorageBytes`), dedup by sha-256, `UPLOAD_FORBIDDEN` for foreign FIDs | ✓ |
| RawR | `GET /resource/{rid}` — anonymous read of public resources; ambiguous 404 for private (read/info/upload-to-foreign-RID/delete all leak nothing) | ✓ |
| RawR | `PUT /resource/{rid}` (ACL modify), `DELETE`, `GET /resource/{rid}/info/`, `GET /resource/resources`, `GET /resource/usage` | ✓ |
| RawR | ACL semantics: public / private / allowlist / denylist (FIDs and bare instance domains, deny beats allow, fail closed) | ✓ |
| RawR | Prose resource URI `/.p2/core/resource/<rid>` (no version segment) mounted alongside the OpenAPI paths | ✓ |
| Profiles | Profile IDs (§3.4, `@pid:fid` syntax) | ✗ (no routes yet; open question, see conformance notes) |
| Gateway | WebSocket/MQTT realtime events (§10) | ✗ (in-memory event bus seam provided) |
| Federation | Outbound s2s: well-known discovery (§5.2), foreign server + actor ID-Cert fetching with full verification (self-signature, CA, DC/domain match, chain, pDN, validity, invalidatedAt, cacheSignature §9.6/§9.7.1) and §9.6 cache-window caching | ✓ |
| Federation | migration/export (§12.1–§12.7), services, abuse, §6.9 bots | ✗ (M3) |

Cryptography: Ed25519 via Node WebCrypto; CSR parsing via pkijs; certificate
generation via `@peculiar/x509`. The pDN profile follows
[polyproto-sdk](https://codeberg.org/polyphony/polyproto-sdk) (`src/lib.rs` OID
constants, `src/types/pdn.rs` DN rules, `crates/polyproto-rs/src/certs`
capabilities): actor certs get `BasicConstraints CA:FALSE` (critical) +
`KeyUsage digitalSignature` (critical); the server cert is the domain CA
(`CA:TRUE, pathLen 0`, `keyCertSign`). Issued certificates are
openssl-parseable (checked); the session id RDN is a **PrintableString** per
beta.16 §3.2 (verified via `openssl asn1parse`).

## The witnessed flow in one minute

```text
browser app (public client, PKCE S256)
  └─ GET /authorize?client_id=cacophony-web&redirect_uri=…&code_challenge=…
       └─ no session → /login (username + password, CSRF, rate limit)
          → consent → one-time code (TTL 120s)
  └─ POST /token { code, code_verifier }
       → { access_token, id_token (EdDSA), hsat, session (pending) }
  └─ POST /.p2/core/v1/idcert/generate  (Bearer hsat, PKCS#10 CSR)
       → actor ID-Cert 201  (exactly one per HSAT)
  └─ second issuance? → 401 sensitive_action_required + nonce
       → new OIDC flow with prompt=login&max_age=0&nonce=…
       → retry with X-P2-Sensitive-Solution: <id_token> → 201
```

## Foreign actor login in one minute (M2 slice, spec §6.8)

```text
helena@homea.test wants an account on THIS server (cacophony.test)
  └─ her ID-Cert was issued by her home server, private key on her device
  └─ GET  /.p2/core/v1/session/auth        → JCS challenge string (§4.6)
  └─ helena signs the entire challenge string with her private identity key
  └─ POST /.p2/core/v1/session/auth { signature, fid, serialNumber }
       → we GET https://homea.test/.well-known/polyproto-core (§5.2)
       → GET /idcert/server   → verify: self-signed, CA, DCs == domain,
         cacheSignature (§9.6)
       → GET /idcert/actor/{fid} → verify chain, pDN (uid=FID/CN=localpart),
         validity, invalidatedAt, cache window (§9.7.1)
       → verify her Ed25519 signature over our challenge → 200 { fsat, session }
  └─ the FSAT is a normal bearer token here: sessions, RawR allowlist reads;
     ID-Cert issuance and RawR uploads stay home-only (403)
```

## Device login in one minute (M2 slice, spec §6.10)

```text
the smart TV can't do a browser OIDC flow
  └─ POST /.p2/core/v1/device/authorize { client_id }
       → { device_code, user_code, verification_uri, expires_in, interval }
  └─ the TV shows the user_code; it polls every `interval` seconds:
       POST /.p2/core/v1/device/token { device_code }
       → authorization_pending … slow_down (+5 s) … expired_token … access_denied
  └─ helena visits the verification_uri in a real browser → embedded OIDC
     login → approves the user_code (CSRF-protected form)
  └─ the TV's next in-interval poll → { hsat, session }   (§4.2.1 pending)
  └─ POST /idcert/generate with the HSAT — the device gets its ID-Cert,
     exactly like any other client (§6.7 starts where §6.10 ends)
```

In the spec's multi-party diagram the home server then exchanges an
authorization code with an upstream IdP as a confidential client; in this
embedded deployment the home server **is** the IdP, so the actor's
authenticated, CSRF-protected approval on the verification page is the
witnessed exchange — or, with `[auth.upstream_idp]` configured (below), the
witness is genuinely an external OP. The flow deliberately does **not** use
the RFC 8628 grant at `/token` (spec: "a custom device authorization flow is
used") — but the standard `device_authorization_endpoint` discovery field
points clients at `/.p2/core/v1/device/authorize`.

## Upstream external IdP login in one minute (M2, v0.6.0; hardened v0.6.1, v0.6.2)

```text
the operator wants a REAL IdP (Keycloak, Authelia, …) for human logins
  └─ cacophony.toml:
       [auth.upstream_idp]
       issuer            = "https://idp.example.com"
       client_id         = "cacophony"
       client_secret     = "…"          # auth_method = client_secret_basic
  └─ GET  /login          → 302 to the OP authorize endpoint
       (state + nonce + PKCE S256, single-use server-side record; the
       state is double-submit-bound to this browser via an HttpOnly
       cookie — an attacker's callback URL dies in the victim's browser).
       prompt / max_age from a /authorize continuation are forwarded to
       the OP so re-authentication actually happens there.
  └─ GET  /callback/upstream?code&state
       → state checked against the browser's cookie (login CSRF)
       → token exchange (Basic auth + code_verifier)
       → ID token verified against the OP JWKS: signature, iss, aud,
         exp, iat, nonce (replay), sub
       → account bound to (iss, sub); first login provisions it with
         the preferred_username localpart, falling back to up-<hash>
         when taken (never steals an existing one)
       → browser session established with the UPSTREAM auth_time —
         an OP-side SSO reuse does not mint local freshness, and the
         prompt=login proof cookie is set only for a fresh OP auth
       → 302 to `next`
  └─ POST /login → 400: the embedded password login is OFF in this mode
```

The (iss, sub) binding is the SCIM §6.2.1 externalId direction; when SCIM
lands, the same pair becomes the provisioning anchor.

`provision = "existing"` (no auto-provisioning) is operated via the CLI —
the 403 "No matching account" page shows the (iss, sub) to bind:

```sh
npm start -- account bind-upstream alice https://idp.example.com <sub>
# binds the existing local account alice (password kept), or creates
# the password-less account if it does not exist yet
```

## Identity migration redirect in one minute (M3 slice, spec §12.2.1, v0.7.0)

```text
helena@cacophony.test (source) wants her identity to point at
helena@homea.test (target)
  └─ source leg (HSAT + proof of key ownership):
       GET  /.p2/core/v1/session/auth   → challenge string (§4.6)
       helena signs it with her private identity key
       POST /.p2/core/v1/session/auth { signature, fid, serialNumber }
            → completion recorded (§4.6 transparency registry, no token)
       POST /.p2/core/v1/migration/redirect  body = target FID
            + X-P2-core-keytrial: [{ signature, fid, serialNumber }]
            → target resolved + verified (local certs or outbound s2s §5.2)
            → 202 while the target has not confirmed
  └─ target leg (proving itself at the SOURCE's server):
       the target completes the §6.8 key-trial flow here (FSAT)
       — or presents its HSAT if it is a local actor —
       POST /.p2/core/v1/redirect/extern?redirectSourceFid=…
            → both sides confirmed → redirect active
  └─ active redirect: GET /idcert/actor/{source} → 307 to the target's
     route on the target's home server (Location serves the target's certs)
  └─ DELETE /migration/redirect?removeActorFid=… (source removes)
     DELETE /redirect/extern?redirectSourceFid=… (target withdraws)
```

Either leg may arrive first. A redirect is one row per source, valid for
exactly one target (a new request re-points it and resets confirmations);
the confirmation legs are withdrawn only by deleting the whole record.
Account migration is not a sensitive action (§12.1) — the key-trial proof
replaces the sensitive-action proof. After the source deletes their
account the server MAY switch to 308 or drop the redirect entirely (we
always answer 307 while the record exists; account deletion itself is not
implemented yet).

## Quickstart

```sh
npm install
cp cacophony.example.toml cacophony.toml   # edit domain/public_base_url/credentials
export CACOPHONY_KEY_PASSPHRASE='long-random-secret'   # required since v0.10.0
npm run dev                                # serves http://127.0.0.1:8477
npm run smoke                              # 264-check end-to-end beta.16 conformance test
```

Bootstrap the first account on an empty data dir:

```sh
CACOPHONY_ADMIN_USERNAME=helena CACOPHONY_ADMIN_PASSWORD='pick-a-good-one' npm run dev
```

Try it by hand:

```sh
# discovery + embedded OIDC provider
curl -s localhost:8477/.well-known/polyproto-core
curl -s localhost:8477/.well-known/openid-configuration

# login through the browser flow at http://127.0.0.1:8477/authorize
# (client_id=cacophony-web, redirect_uri=http://127.0.0.1/callback),
# then exchange the code — the HSAT comes out of POST /token only.

# upload a public resource (RID chosen by the client!)
curl -s -X POST "localhost:8477/.p2/core/v1/resource/hello.txt?resourceAccessProperties=$(printf '{"private":false,"public":true}' | jq -sRr @uri)" \
  -H "Authorization: Bearer $HSAT" \
  --data-binary 'hello cacophony'

# anonymous read
curl -s localhost:8477/.p2/core/v1/resource/hello.txt
```

Dev login backdoor (testing only, **404 unless enabled**):

```sh
CACOPHONY_DEV_LOGIN=1 npm run dev
curl -s -X POST localhost:8477/.p2/dev/login \
  -H 'Content-Type: application/json' \
  -d '{"fid":"helena@cacophony.test"}'
```

Run it under Bun too: `bun run src/index.ts` (Hono + @hono/node-server are
Bun-compatible).

## Bind address / Docker

`server.host` (env `CACOPHONY_HOST`, default `127.0.0.1`) controls the bind
address. The Dockerfile sets `ENV CACOPHONY_HOST=0.0.0.0`, so
`docker run -p 8477:8477` actually reaches the server:

```sh
docker build -t cacophony .
docker run -p 8477:8477 \
  -e CACOPHONY_DOMAIN=your.example.net \
  -e CACOPHONY_PUBLIC_BASE_URL=https://your.example.net \
  -e CACOPHONY_ADMIN_USERNAME=you -e CACOPHONY_ADMIN_PASSWORD=secret \
  -v cacophony-data:/app/data cacophony
```

Behind a TLS-terminating reverse proxy, set `secure_cookies = true` (or serve
`public_base_url` over https — `auto` derives it).

## Storage layout

```
data/                # 0700
├── cacophony.db          # SQLite metadata (WAL, 0600): users, web_sessions,
│                         # sessions (HSATs), foreign_sessions (FSAT hashes),
│                         # device_grants, sensitive_nonces, resources,
│                         # actor_certs (ID-Cert registry, v0.7.1),
│                         # key_trials + completions (§4.6, v0.7.1), redirects,
│                         # deleted_accounts (§12.2 308 switch, v0.8.0)
├── identity.json          # server CA key + server ID-Cert — encrypted at rest
│                         # (AES-256-GCM envelope, v0.10.0; 0600)
├── oidc_key.json          # Ed25519 OP signing key for ID tokens — encrypted at
│                         # rest (same envelope format, v0.10.0; 0600)
├── *.json.imported        # pre-0.6.0 JSON stores, kept after the one-shot import
└── blobs/<sha256>         # content-addressed blobs, deduplicated (0600, dir 0700)
```

Metadata lives in one SQLite file via Node's built-in `node:sqlite` driver —
no native addon, no extra dependency. A pre-0.6.0 data dir is migrated
automatically on first boot: each legacy JSON store is imported and renamed
to `<name>.json.imported` (kept for forensics; the import is idempotent). Key
material stays in dedicated files on purpose: the OP key is deliberately
separate from the server CA key — different rotation lifetimes, revoking one
must not force the other. Blob storage stays content-addressed.

## Key encryption at rest (v0.10.0; KDF handling hardened v0.10.1)

`data/identity.json` (the server CA key) and `data/oidc_key.json` (the OIDC
provider signing key) are stored as AES-256-GCM envelopes, not plaintext
JSON: scrypt (N=16384, r=8, p=1) derives the key from your passphrase and a
per-file random salt, the GCM nonce is random per file, and the AAD binds the
ciphertext to the envelope format version and the file name — a ciphertext
swapped between files fails authentication. The scrypt parameters are recorded
in every envelope; on decrypt they are validated (n a power of two in
[1024, 2^22], r/p integers in [1, 255], allocation within a 32 MiB cap) and
applied exactly as recorded (v0.10.1). Public material (the server
ID-Cert PEM, the JWKS `x`) is inside the encrypted payload, but everything
the network serves is unchanged after migration: same cert, same serial, same
OIDC `kid`.

**Providing the passphrase** (never on the command line — argv is visible in
`ps`; the value is never logged):

1. `CACOPHONY_KEY_PASSPHRASE` — the passphrase directly (convenient, but
   readable via `/proc/<pid>/environ` by the same user; prefer the file).
2. `CACOPHONY_KEY_PASSPHRASE_FILE` — path to a regular file, **mode 0600**
   (group/other bits → the server refuses to start), containing the
   passphrase; one trailing newline is tolerated.

The env variable takes priority when both are set. Errors, all fatal at
startup (fail closed): passphrase set but empty; file missing/unreadable,
mode too open, or empty; no passphrase at all; wrong passphrase; a corrupted
or tampered envelope (GCM authentication failure).

**First boot / migration**: a fresh data dir writes the two keys already
encrypted. An existing plaintext `identity.json`/`oidc_key.json` is migrated
on the first boot WITH a passphrase — atomically (temp file + fsync +
rename, 0600) so a crash mid-migration never leaves a half-written key; the
plaintext is gone after the rename. The server identity itself does not
change.

**Development opt-out**: `CACOPHONY_KEY_PASSPHRASE_UNENCRYPTED=1` keeps keys
in plaintext exactly as pre-v0.10.0 (loud warning at every boot). Without a
passphrase and without this flag the server refuses to start — it never
silently continues on open key material.

**Backups**: copy the data dir as before, but the copy is only as good as the
passphrase — losing it loses the CA key and the OP key (issued actor certs
keep verifying until expiry via their own copies elsewhere, but no new certs
can be signed; the server identity and its serial would have to be recreated,
breaking federation caches). Store the passphrase (or a copy of the 0600
passphrase file) separately from the backups; test that a restored backup
boots with it. There is no passphrase recovery mechanism — by design.

## Roadmap

- **M2 (in progress)**: ~~outbound s2s cert fetching + `POST /session/auth`
  completion~~ — **done in v0.4.0** (foreign actor authentication, FSATs,
  cross-instance smoke). ~~Input-constrained device flow (§6.10)~~ — **done
  in v0.5.0** (device/authorize + device/token polling with the full
  authorization_pending/slow_down/expired_token/access_denied/HSAT state
  machine, verification page behind the OIDC web login, single-use
  device_codes, smoke-tested through to a device-issued ID-Cert). **v0.5.1**
  — review round: device-flow login for anonymous browsers, the
  `POST /session/auth` SSRF-amplifier gate + `api` origin pinning, request
  type validation, port-aware + validity-clamped federation caches. **v0.6.0
  — the M2 remainder minus SCIM: SQLite metadata (node:sqlite, one db,
  automatic JSON import on first boot) and upstream external IdP mode
  (confidential OIDC client toward a third-party OP with ID-token
  verification and (iss, sub)-bound auto-provisioning), plus two hardening
  notes from the v0.5.1 review: s2s loopback/plain-http is now behind an
  explicit `[s2s] allow_loopback` dev knob (default OFF — a FID with a
  literal loopback domain must not be an SSRF vector on public instances),
  and the §6.10 device-grant sweeper runs on a timer
  (`[auth] device_sweep_interval_s`, default 60 s) in addition to the
  piggyback sweep. Remaining M2 chunk: SCIM provisioning
  (externalId = `iss|sub` mapping — the upstream-IdP binding already
  stores exactly that pair) — kept on the roadmap, but per
  [polyproto-dot-org#235](https://codeberg.org/polyphony/polyproto-dot-org/issues/235)
  SCIM may end up optional-for-whoever-wants-it rather than MUST; watch that
  issue.
- **M3 (started in v0.7.0)**: ~~identity migration redirects (§12.2.1)~~ —
  **done in v0.7.0, hardened in v0.7.1** (dual source/target confirmation,
  local key-trial completions, 307s on /idcert/actor/{source}, both
  confirmation orders, withdrawal by either side, §4.6 transparency;
  v0.7.1: the cert and trial registries persist across restarts and every
  proof path demands a live, unexpired certificate);
  ~~account deletion (§12.2)~~ — **done in v0.8.0** (DELETE /account,
  sensitive action, transactional sweep; surviving source-redirects answer
  308, target-side redirects are dropped, resources/certs/sessions are
  removed with the account, and a re-registered FID starts clean).
  ~~§12.5/§12.7 export/import~~ — **done in v0.9.0** (GET /data behind the
  key-trial gate builds the §12.7 tar.gz — RawR files with extensions when
  the Content-Type is known, access_properties.p2al, certs/ PEMs, empty
  messages/crypt_certs placeholders; POST /migration/data behind the §6.6
  sensitive gate imports atomically — idempotent re-import, 409 on own RID
  with different content, ambiguous 404 on a foreign-owned RID).
  ~~§9.2 early revocation of ID-Certs~~ — **done in v0.11.0** (DELETE
  /idcert/{serialNumber}, Cacophony-defined route; §6.6 sensitive gate with
  the current-session exemption, synchronous session kill, invalidatedAt +
  cacheSignature §9.6 detection, no CRL/OCSP). Still
  open in M3: gateway events over the event-bus seam (spec §10 opcodes; MQTT
  upstream proposal pending — see polyphony discussions), RawR previews,
  §12.3 re-signing, §12.4 batches (both blocked on a message layer — see the
  v0.9.0 design note).
- **Conformance**: run [stimmgabel](https://codeberg.org/polyphony/stimmgabel)
  against issued certs/signatures once it is ready; re-audit on every spec
  bump (beta.16 audit done in v0.3.0 — see below). Interop re-check
  (2026-12-22): **neither sonata nor josata can serve as an s2s test peer
  today.** [sonata](https://codeberg.org/polyphony/sonata) (Rust, official)
  targets beta.13 wire formats; its route table now marks `idcert/server`,
  `idcert/actor`, `session/auth` and `keytrial` as *partial coverage* —
  progress, but a full cross-implementation key trial needs them complete —
  and it requires a Rust toolchain + PostgreSQL to build at all. A
  `[s2s.host_overrides]` cross-check of well-known/server-cert wire formats
  against a hosted sonata instance is the first interop target once one is
  reachable. [josata](https://codeberg.org/mewi/josata) (Deno, third-party)
  serves only well-known + a non-spec `/.nonp2/...` idcert route and an OIDC
  *client* toward an upstream IdP — zero s2s surface, not a peer (though it
  usefully models the upstream-external-IdP deployment we shipped in v0.6.0).
  Until then the two-instance self-federation smoke suite is the
  executable s2s control.
- **Profiles**: §3.4 profile IDs have no routes in any implementation yet —
  tracked as an open question, not scheduled.

## Design notes / known limitations (v0.11.0)

- **v0.11.0 M3 slice: §9.2 early revocation of ID-Certs.** The prose fixes
  the complete semantics but no API route (neither the beta.16 prose nor the
  beta.13-era OpenAPI), so `DELETE /.p2/core/v1/idcert/{serialNumber}` is a
  **Cacophony-defined route** — explicitly documented as such in
  conformance.md, not presented as a spec route. The serial is decimal (the
  same encoding §4.6 completions use). Revoking any certificate other than
  the one authenticating the request runs the full §6.6 sensitive gate
  (401 challenge → `X-P2-Sensitive-Solution` → 403); revoking the CURRENT
  session's own certificate is the sign-out analog — no proof needed. The
  revocation flips `invalidated_at` (idempotent — a repeat is a clean 204),
  synchronously revokes every session whose currently-bound certificate is
  that serial (renewals keep the session but rebind to the new serial, so a
  superseded cert's session survives; unbound "additional" certs kill
  none), and the certificate immediately fails every proof path: local
  §4.6 completions cannot be recorded over it and `X-P2-core-keytrial`
  presentations referencing it fail both the §12.2.1 redirect and the
  §12.5 export gates. `GET /idcert/actor/{fid}` serves `invalidatedAt` and
  the cacheSignature covers it (§9.6 revocation detection) — a foreign
  server holding a cached envelope keeps it only until its
  `cacheNotValidAfter`; the next fetch sees the revocation. The server
  ID-Cert is not addressable (403 — §9.3 rotation is operator business);
  another actor's serial is a plain 404; foreign actors revoke at their home
  server (403). No CRL/OCSP — the spec explicitly does not require them
  (§9.2's own note about CRLs). 21 new smoke checks (289 total), covering
  both halves of the gate, the synchronous session kill, the dead proof
  paths, the cache envelope, idempotency and a restart.

- **v0.10.1 bugfix round** (two fixes, both regression-tested; 4 new smoke
  checks, 268 total).
  - **keyvault KDF parameters were neither applied nor validated.** The
    envelope's recorded scrypt params were passed to Node as `{n,r,p}` —
    `crypto.scryptSync` only recognises `N` (or `cost`), so the lowercase
    `n` was silently ignored and Node's default cost was used; v0.10.0
    worked only by the accident that 16384 == the default. Now the params
    are passed explicitly (`N`, `r`, `p`, and `maxmem` — note that Node
    silently ignores a `maxmemory` option) and validated up front (n must
    be a power of two in [1024, 2^22]; r/p integers in [1, 255]; the
    128*n*r allocation within a 32 MiB cap), so an envelope written with
    non-default params decrypts with exactly those, an invalid param set
    is rejected as malformed before any KDF work, a valid-but-different
    rewrite fails GCM authentication (indistinguishable from a wrong
    passphrase), and existing v0.10.0 envelopes (n=16384, r=8, p=1) read
    unchanged.
  - **the §12.7 import body cap was checked after buffering.**
    `import_max_body_bytes` was compared against the body only after
    `arrayBuffer()` had read all of it. Now an honest oversized
    Content-Length answers 413 before any body byte is read, and a lying
    or absent Content-Length is capped while streaming — the rest of the
    request body is cancelled, never buffered. Proven by raw-socket probes
    that declare a 32 MiB body but never finish sending: v0.10.0 would
    hang waiting for the full body, v0.10.1 answers 413 immediately.

- **v0.10.0: server private keys encrypted at rest.** `identity.json` and
  `oidc_key.json` become AES-256-GCM envelopes (scrypt N=16384/r=8/p=1 with
  per-file random salt; random 12-byte nonce; AAD bound to the envelope format
  version AND the file name — see the dedicated README section for operator
  usage). Passphrase from `CACOPHONY_KEY_PASSPHRASE` or
  `CACOPHONY_KEY_PASSPHRASE_FILE` (0600, env wins when both set; empty/absent/
  wrong/tampered all fail closed at startup with clean operator messages).
  No passphrases in argv (visible in `ps`) and none in logs. A pre-v0.10.0
  plaintext data dir migrates on the first passphrase-bearing boot — atomic
  replace (temp + fsync + rename, 0600), plaintext gone, cert/serial/kid
  unchanged (regression-tested end-to-end). Explicit dev opt-out:
  `CACOPHONY_KEY_PASSPHRASE_UNENCRYPTED=1` (plaintext keys + loud warning;
  documented, not default). The CLI (`account bind-upstream`) never touches key
  material and needs no passphrase. 8 new smoke checks (264 total): envelopes
  on disk carry no PEM/private JWK; the decrypted envelope equals the live
  served cert; passphrase-file/empty/missing/tamper/AAD-swap failures;
  plaintext→encrypted migration identity preservation; same-passphrase
  restart; wrong/absent/empty passphrase boots exit non-zero.

- **v0.9.1 bugfix round** (external review of v0.9.0, all regression-tested;
  the USTAR long-name bug). A USTAR header's name field holds 100 bytes, but
  RIDs may run to `config.rawr.max_rid_chars` (default 128) — so
  `rawr/<rid>.<ext>` could reach ~133 bytes, v0.9.0 silently truncated the
  tar name while `access_properties.p2al` kept the full key, and a server
  could not re-import its own export. Fixes + hardening:
  - the tar writer emits USTAR prefix splits (prefix ≤ 155 / name ≤ 100)
    where a '/' split exists and PAX 'x' `path` records otherwise (RID
    charsets have no inner '/', so unsplittable names always take PAX);
    GNU tar lists the archives verbatim. The reader accepts USTAR prefix,
    GNU 'L' long names and PAX 'x'/'g' headers — archives made by the
    system tar (gnu/pax/ustar formats) import too;
  - the import conflict check hashes the candidate content WITHOUT writing
    the blob: a 409 DUPLICATE_RID leaves no orphan file, and a ROLLBACK now
    unlinks exactly the blobs the failed import created (tracked via
    `ensureBlobTracked` + `releaseBlobs`), leaving shared content intact;
  - `certs/` files are validated with a real `X509Certificate` parse, not a
    BEGIN-marker regex — lookalike PEMs are a 400;
  - `GET /data` sets `Cache-Control: no-store, private` — a personal data
    export must never sit in a shared cache;
  - import ceilings in `[migration]` (`import_max_body_bytes`,
    `import_max_files`, `import_max_unpacked_bytes`, each with a
    `CACOPHONY_IMPORT_*` env override; defaults 256 MiB / 4096 files /
    512 MiB): over-cap archives are 413, and `gunzipSync` runs with
    `maxOutputLength` so a gzip bomb cannot balloon the process;
  - import RID length follows `config.rawr.max_rid_chars` (was a hardcoded
    128); when an exported max-length RID got `.<ext>` appended and the
    file name exceeds the cap, the import strips that one known extension
    back off — the exact inverse of the export-side append — so a
    max-length RID with a known Content-Type roundtrips. Names within the
    cap keep their extension as the RID (the file name IS the resource ID,
    §12.7's example). 10 new smoke checks (256 total).
- **v0.9.0 M3 slice: data export/import (spec §12.5 + §12.7).** Export:
  `GET /.p2/core/v1/data` (route per the audited OpenAPI beta.13; the current
  typespec composes both routes under `/migration/data` — prose defers to the
  API docs, we keep beta.13) requires a Bearer HSAT plus `X-P2-core-keytrial`
  with a server-RECORDED, unexpired completion over the actor's live ID-Cert —
  the exact gate of `POST /migration/redirect` (missing header → 401, rejected
  completion → 403). The export is synchronous and in-memory; the OpenAPI's
  204+Retry-After variant never happens. The archive: `export<20 digits>-<fid>
  .tar.gz`, `messages.p2mb` = `[]` (no message layer), `rawr/<rid>` (a known
  Content-Type appends its extension unless the RID already ends in one),
  `rawr/access_properties.p2al` keyed by file names, `certs/*.pem` (all stored
  ID-Certs), `crypt_certs.p2epk` = `[]` (no encrypted key material). The
  served file name IS the resource identifier on the target server — §12.7's
  own example URI includes the `.jxl` extension, so import never strips
  extensions (v0.9.1 nuance: a known trailing extension is stripped back off
  only when the file name exceeds the RID length cap). Import: `POST /.p2/core/v1/migration/data` — a §6.6 sensitive
  action (401 challenge → proof → 403), all-or-nothing (validated, conflicts
  and quota resolved BEFORE any write; rows in one transaction; blobs are
  written before it and an orphan on rollback is harmless because they are
  content-addressed and unreferenced). Re-importing the same archive is
  idempotent (identical self-owned RIDs skipped); a self-owned RID with
  different content is 409 DUPLICATE_RID; a RID owned by another actor is
  the ambiguous 404 (§7.3.1). Non-empty `messages.p2mb` or `crypt_certs.p2epk`
  → 400: this server has no message layer (migrate via §12.3 re-signing) and
  no §9.8 encrypted-key storage — refusing beats silently dropping data.
  Imported certs are PEM-validated but NOT registered as issued certificates:
  the new home server issues its own; §12.7 leaves the import semantics of
  `certs/` open (flagged in the conformance audit). 16 new smoke checks cover
  export contents, both gates, cross-instance import with byte-identical
  resources and preserved ACLs, idempotent re-import, both conflict kinds,
  all-or-nothing rollback and malformed archives.
- **Why not §12.3/§12.4 next**: re-signing and message batches are defined
  over stored MESSAGES ("message batches of all messages sent by the user");
  cacophony deliberately has no message store yet, so both are shelved until
  a message layer exists. §12.5 export/import only needs static data, which
  is exactly what RawR holds — hence the order.

- **v0.8.1 bugfix round** (external review of v0.8.0, regression-tested;
  227 checks kept green + 3 new):
  - **`account bind-upstream` CLI skipped the re-registration purge.** The CLI
    constructed its `UserStore` without the `onUserCreated` callback, so an
    account created offline over a DELETED FID kept the predecessor's stale
    §12.2.1 redirect + `deleted_accounts` marker (a live 308!) until its first
    ID-Cert issuance — only the web-flow re-registration purged at creation.
    The hook moved into `migration/purge.ts` (`onUserCreatedPurge`) and both
    index.ts and cli.ts wire the exact same callback; the issuance route keeps
    its guard as defense in depth. Regression-tested: a planted 308 trap is
    gone the moment the CLI returns, before any certificate exists.
- **v0.8.0 M3 slice: account deletion (spec §12.2).** The prose defines no
  deletion API — only the consequence for §12.2.1 redirects ("After the
  redirection source deletes their account, Server A MAY select to either
  respond with 308 Permanent Redirect, or to remove the redirect entirely").
  Cacophony implements `DELETE /.p2/core/v1/account` as a first-class core
  route and answers **308**: a deleted source keeps pointing clients at the
  migrated identity instead of dropping them into a 404. The route is ALWAYS
  a sensitive action (§6.6: 401 challenge → `prompt=login&max_age=0` →
  `X-P2-Sensitive-Solution`; 403 on any rejected proof). The sweep runs in ONE
  SQLite transaction (v0.6.1 pattern; blob files are unlinked only after
  COMMIT): the user row (the FID localpart is freed), every internal session,
  every browser web session, every approved-but-unredeemed device grant, every
  issued actor ID-Cert, every recorded §4.6 key-trial completion (the
  challenge rows themselves are ownerless and simply expire), and all RawR
  resources the actor owns (blob refcounts honored — content shared with
  other owners survives). Redirect records where the deleted actor is the
  TARGET are dropped: "Redirection targets MUST be valid actors". Where the
  actor is the SOURCE, the record survives and a `deleted_accounts` marker
  flips 307 → 308 (persisted, restart-proof). A re-registered FID starts
  clean: the account-creation hook and the initial-issuance route purge the
  stale marker + redirect, so a newcomer does not inherit the predecessor's
  308 toward some third actor. 16 new smoke checks cover the whole lifecycle
  including a restart mid-way and the re-registration purge.
- **v0.7.2 bugfix round** (external review of v0.7.1, all regression-tested;
  209 checks kept green + 2 new):
  - **Supersession missed a case-variant session id.** The renewal route
    (PUT /idcert) accepts a CSR presenting the bound session id in a
    different case (§3.2 comparisons are case-insensitive), but
    `ActorCertStore.invalidateLiveBySession` matched `session_id = ?` exactly
    — the old certificate stayed live and two live certs ended up sharing one
    case-insensitive session id. The supersession UPDATE now matches
    `LOWER(session_id) = LOWER(?)` (the session id charset is ASCII-only, so
    SQLite's LOWER is exact). Regression-tested: a renewal with
    `SESS-HELENA-1` over a `sess-helena-1` cert leaves exactly ONE live cert
    for that session id, and it is the renewed one.
  - package-lock.json was left at 0.6.1 since the v0.6.2 round; now kept in
    sync with package.json (0.7.2).
- **v0.7.1 bugfix round** (external review of v0.7.0, all regression-tested;
  196 checks kept green + 13 new):
  - **Actor certificates and key trials were in-memory.** `actorCerts` and
    `keyTrials` lived in Maps, so a restart 404ed `GET
    /idcert/actor/{fid}` and wiped every recorded §4.6 completion — the
    §12.2.1 migration legs (local `POST /session/auth` completion, the
    `X-P2-core-keytrial` proof) stopped working until the actor re-issued.
    Both registries now persist in cacophony.db (`actor_certs`,
    `key_trials` + `key_trial_completions`; CREATE TABLE IF NOT EXISTS, no
    versioned migration step). Regression-tested by restarting the server
    mid-run: certs serve, a pre-restart completion still proves a redirect.
  - **Proof paths accepted stale or expired keys.** `hasValidLocalCert`
    (migration) and the local `POST /session/auth` completion checked only
    `invalidatedAt`, not the certificate's validity window, and
    `recordedCompletion` never verified the completion's serialNumber
    against the actor's CURRENT live certificate — a superseded renewal or
    an expired cert could pass as proof of key possession. All three paths
    now require a live, unexpired certificate, and a presented completion
    must carry the serialNumber of the currently live cert. Regression
    tests: a recorded completion goes stale after a renewal (403), and a
    genuinely expired cert (crafted with the real CA key, seeded into the
    registry) completes nothing (403) and cannot be a migration target
    (400).
  - **`GET /idcert/actor/{source}` could 500.** The `apiBaseFor` discovery
    of the redirect target's home server was unguarded — an unreachable
    target now answers 502, like every other s2s outage. Regression-tested
    by killing the target instance mid-run behind an active redirect.
- **v0.7.0 M3 slice: identity migration redirects (spec §12.2.1).** The
  source leg (POST /migration/redirect) demands a server-RECORDED, unexpired
  local key-trial completion presented via X-P2-core-keytrial — POST
  /session/auth now completes LOCAL key trials too (verification against the
  ID-Cert this server issued, completion into the §4.6 transparency
  registry, no session token minted). The prose asks for trials over "all
  keys with which the actor has sent messages with on this server"; we store
  no messages, so the exact set is unknowable — we require a trial over at
  least one LIVE ID-Cert of the actor (flagged in the conformance audit).
  The target leg (POST /redirect/extern) accepts the target's session at the
  source's server — an FSAT from the §6.8 flow (exactly the challenge leg
  the prose sequence draws) or an HSAT for a local target. Active redirects
  answer 307 on GET /idcert/actor/{source} toward the target's route; after
  account deletion the prose allows 308 or removal — since v0.8.0 deletion
  exists and the surviving source redirect answers 308 (see the v0.8.0 slice
  below). Redirect records
  persist in the `redirects` table (one row per source, one target each,
  both confirmation flags). 19 new smoke checks cover both confirmation
  orders, foreign AND local targets, the cross-instance 307 (following the
  Location actually serves the target's certs), forged/absent key-trial
  presentations, non-target sessions, withdrawals and cleanup.
- **v0.6.2 bugfix round** (external review of v0.6.1, all regression-tested;
  172 checks kept green + 5 new):
  - **`max_age=0` was second-strict.** `auth_time` is a second-granularity
    wall-clock reading, so a password login finished in the PREVIOUS second
    already counted as stale: `/authorize` ignored the REAUTH proof cookie and
    bounced the just-authenticated browser (the sensitive-action flow,
    `prompt=login&max_age=0`) back to `/login`; in upstream mode the callback
    400ed a fresh login whose OP `auth_time` was one second in the past. Every
    `max_age` comparison (interactive `/authorize`, `prompt=none`, upstream
    callback) now grants a 5 s leeway (`MAX_AGE_LEEWAY_S`) — enough for the
    second tick plus cross-host clock skew, far below any real staleness
    threshold (the prompt=login proof window stays 60 s, the OP freshness
    window 120 s). Regression-tested with a 1.2 s-delayed authorize, a
    `prompt=none` with `auth_time=now-1`, and an upstream callback with
    `auth_time=now-1` under `max_age=0`.
  - **Upstream auto-provision gated on the wrong username.** The availability
    check tested the deterministic `up-<hash>` FALLBACK even when a FREE
    `preferred_username` had been selected — an unrelated third-party account
    that happened to squat the fallback name 403ed a login whose chosen
    localpart was perfectly usable. Auto-provision now tests the occupancy of
    the localpart ACTUALLY chosen; the 403 page names both when both are
    taken.
- **v0.6.1 bugfix round** (external review of v0.6.0, all regression-tested;
  160 checks kept green + 12 new):
  - **Login CSRF in upstream mode was possible.** `state` lived only in a
    server-side record, so an attacker could complete the OP leg themselves,
    intercept the callback URL and hand it to a victim — logging the victim
    into the attacker's account. The state is now bound to the browser via an
    HttpOnly double-submit cookie (path-scoped to `/callback/upstream`,
    single-use); the callback refuses any state the same browser did not
    start. Negative smoke test included.
  - **`prompt=login` / `max_age` were unenforceable in upstream mode.** They
    were not forwarded to the OP, and the callback stamped the local
    `auth_time` with `now` on SSO reuse plus set the re-auth proof cookie
    unconditionally — so a sensitive-action proof got fresh `auth_time`
    without fresh authentication. Now: prompt/max_age from the `/authorize`
    continuation are forwarded to the OP; the session keeps the UPSTREAM
    `auth_time` (touchAuthTime with the OP value — SSO reuse does not refresh
    it); the proof cookie is set only when the upstream auth is fresh
    (≤ 120 s); and a login that was supposed to re-authenticate but did not
    is refused outright (400). `/authorize` also re-checks `max_age` against
    the session's auth_time even when the proof cookie is presented.
  - **JSON→SQLite migration was not atomic.** A failing legacy file logged
    the error, still set `json_import_done` and left its half-inserted rows —
    never retried. Each file now imports in its own transaction (rollback on
    failure), failed files keep their name (retried next boot; successful
    ones are renamed away) and the done flag lands only when everything
    imported. Smoke-tested with users/web_sessions/device_grants + a corrupt
    resources.json across three boots.
  - **Housekeeping:** a taken `preferred_username` now falls back to the
    deterministic `up-<hash>` localpart instead of  403ing the identity's
    first login (the 403 page lists the (iss, sub) for the CLI); and
    `provision = "existing"` is operable via `npm start -- account
    bind-upstream <username> <iss> <sub>`.
- **v0.6.0 release** (SQLite metadata + upstream external IdP mode, both
  smoke-tested; 160 checks):
  - **SQLite via `node:sqlite`**: no native addon (better-sqlite3 would
    need a per-platform build), WAL journaling, db 0600 inside the 0700 data
    dir. The one-shot JSON import renames legacy files to `.json.imported`
    instead of deleting them.
  - **Upstream external IdP mode**: state + nonce + PKCE are kept in a
    server-side single-use record (10 min TTL) — a server restart mid-login
    simply fails that login. ID-token verification accepts the asymmetric
    JOSE algs (RS/PS/ES/EdDSA), rejects `none`/HMAC, requires the issuer to
    be https unless loopback or the explicit dev `allow_plain_http`.
    Auto-provisioning takes only FREE usernames (falling back to the
    deterministic `up-<hash>` localpart); an upstream identity can
    never take over an existing local account. `provision = "existing"
    restricts logins to accounts bound via the `account bind-upstream` CLI.
  - **s2s loopback is opt-in** (`[s2s] allow_loopback`, default OFF since
    v0.6.0): previously loopback domains were always allowed over plain
    http, which on a public instance is an SSRF vector toward the server's
    own host. `host_overrides` remains the explicit dev knob for
    loopback-to-loopback federation.
  - **Device-grant sweeper on a timer** (`[auth] device_sweep_interval_s`,
    default 60 s, 0 = off): an approved-but-never-polled grant no longer
    keeps its raw HSAT until unrelated `/device/authorize` traffic runs the
    piggyback sweep. Expired grants are retained for
    `device_redeem_grace_s` (default 300 s) so late polls still get the
    spec-defined `expired_token` instead of `invalid_grant`.
- **v0.5.1 bugfix round** (external review of v0.5.0, all regression-tested,
  141 checks kept green + 10 new):
  - **Device-flow login for anonymous browsers was broken.** `safeNext()`
    only accepted `/authorize...` targets, so the actor signing in at
    `/device` was silently redirected to a bare `/authorize` (400) after the
    login POST. `safeNext` now also accepts `/device` (and `/device?error=…`
    feedback), and the full anonymous path
    (`GET /device -> /login?next=%2Fdevice -> POST /login -> 302 /device ->
    200 approval form`) is smoke-tested.
  - **`POST /session/auth` was an outbound-request amplifier.** Completions
    now check that at least one unexpired, still-unused key trial exists
    BEFORE any network call — a POST naming an arbitrary foreign FID no
    longer triggers discovery + cert fetches (verified by counting a stub
    server's inbound requests). The fetched well-known's `api` field is
    additionally restricted: it must be an absolute URL whose origin
    (scheme+host+port) equals the origin the discovery document was served
    from — otherwise it is both an SSRF and an http-downgrade vector.
  - **Non-string body fields on `POST /session/auth` (`{"fid":123}`) were a
    500 TypeError** — every field is type-validated and answers 400.
  - **`FederationClient` caches** are keyed by domain **and port**
    (`homea.test` vs `homea.test:8448` no longer share discovery/server-cert
    entries), and every cache window is clamped by the certificate's own
    `notAfter` so an expired cert cannot be re-served from cache.
  - Housekeeping: `package-lock.json` caught up to the real version; the
    `session.created` event for FSAT minting is published once (by the
    `ForeignSessionStore`, not additionally by the route handler);
    approved-but-never-redeemed device grants are force-dropped by the
    sweeper once `expiresAt + 300 s` passes, bounding how long a raw HSAT
    sits in `device_grants.json`.
- **v0.5.0 M2 slice** (input-constrained device flow, §6.10):
  `device_code`s are stored as sha-256 hashes (like FSATs) and are
  single-use — the grant is deleted at the poll that hands out the HSAT, and
  unknown/consumed codes answer `invalid_grant`. user_codes are 8
  unambiguous characters (no `0/O`, `1/I/L`), TTL 600 s (the spec's
  recommended 10-minute maximum), and each wrong verification attempt is
  per-IP throttled (10 misses / 15 min, then 429) per the spec's brute-force
  requirement; polling is rate-limited per device_code with the spec's
  `slow_down` semantics — the +5 s interval increase is permanent for the
  grant, as in RFC 8628. The HSAT + §4.2.1 pending session are minted at
  approval time and handed out at the next in-interval poll (persisted in
  `device_grants.json`, 0600; the raw HSAT is dropped once handed out, and
  never survives a restart after handout). **Shape note:** the prose defines
  the response fields only in the sequence diagram; the success body is
  `{ hsat, session }`, mirroring our `/token` extension and the §6.8
  `{fsat, session}` completion — tracked as a drift watch item in
  docs/conformance.md.
- **v0.4.0 M2 slice** (outbound s2s federation, smoke-tested across two
  live instances): `POST /session/auth` now fetches the foreign home
  server's well-known + server ID-Cert + actor ID-Certs and verifies them
  (self-signature, CA flag, DC components equal to the visible domain per
  §5.2 rule 5, issuer DN equality, chain signature, pDN rules, validity
  window, `invalidatedAt`, cache envelope signature per §9.6) before the
  challenge signature check; results are cached per the origin-controlled
  `cacheNotValidBefore/After` window. Unreachable foreign servers answer
  **502**, verification failures **403**. The completion handler identifies
  the solved challenge by verifying the signature against every
  outstanding, unexpired, still-unused trial (the wire body carries no
  challenge reference — see drift note 13). FSATs are stored hashed
  (sha-256), and a new key trial against the same certificate REPLACES the
  active FSAT (§6.4 "one active access token per session").
- **Dev/test federation knobs** (`[s2s]` in cacophony.toml): `host_overrides`
  maps domains to explicit base URLs so loopback instances can federate
  without DNS; `allow_plain_http` permits plain http:// for non-loopback
  origins; `allow_loopback` permits literal loopback domains (default OFF
  since v0.6.0). All are off by default; production federation is https + DNS.
- **v0.3.1 bugfix round** (found in external review, all regression-tested):
  login-error pages now ship a matching fresh CSRF cookie (retry after a
  wrong password works); logging in as a different account over a live
  browser session destroys the old session instead of keeping "signed in
  as alice"; `sessions.json` / `sensitive_nonces.json` / `resources.json` /
  blob files are persisted 0600 (tmp files too) and the data dir 0700; a
  JSON-null JWT header in a sensitive-action proof is a 403 (was a 500);
  invalid base64 in a CSR PEM is a 400 and never consumes the initial
  ID-Cert allowance; `WebSessionStore.verifyCsrf` fails closed on missing
  sessions / empty tokens; `prompt=none` with a stale `max_age` returns the
  OIDC `login_required` redirect error (was a `/login` redirect);
  `npm start` pointed at the wrong build output.

- **Embedded IdP by default; upstream-IdP mode since v0.6.0.** The spec models
  the home server as a confidential OIDC client toward a *separate* IdP;
  cacophony defaults to hosting the OP in-process (the `oidc_discovery`
  field points at its own `/.well-known/openid-configuration`). The
  client-facing contract is preserved exactly — PKCE S256 public client, HSAT
  minted only at the token endpoint after the witnessed exchange, client
  software never receives upstream OIDC credentials. With
  `[auth.upstream_idp]` configured, the spec's multi-party shape is live:
  browser logins are witnessed by the external OP (and the embedded password
  login is disabled).
- **`sub` is the FID.** With no SCIM yet, ID-token `sub` = `user@domain`
  (mutable localpart!). §6.2.1's stable mapping (`iss|sub`, SCIM externalId)
  replaces it once SCIM lands; the internal immutable account id already
  exists in the `users` table for that switch-over, and upstream-IdP accounts
  already carry the (iss, sub) binding. Whether SCIM stays a MUST at
  all is an open spec question
  ([polyproto-dot-org#235](https://codeberg.org/polyphony/polyproto-dot-org/issues/235)) —
  either way that internal id is the migration anchor.
- **Every code exchange mints a new HSAT**, including the token exchange a
  sensitive-action flow performs to obtain its ID token. That matches the
  spec's "a new witnessed login establishes a new HSAT-bound session" (§6.7)
  but means session records accumulate; they are revocable via
  `DELETE /session/{id}`.
- **Dev login is not authentication.** It exists so the slice stays testable
  without a browser; it is not even mounted unless `CACOPHONY_DEV_LOGIN=1`.
- **Server private keys are stored unencrypted** (JWKs, 0600). Fine for a
  skeleton on your own box; fix before multi-user.
- **Certificate serials** are random-but-safe-integer (53 bits) + counter —
  exact JSON numbers for `SessionRecord.idCertSerial`. No CRL/OCSP — §9.2
  early revocation (v0.11.0) plus `invalidatedAt`-carrying cache envelopes
  (§9.6) are the detection mechanism, and the spec requires no more.
- **RawR**: neither public nor private defaults to *private* (fail closed).
  `Content-Length` must match the body. RID charset is conservative
  `[A-Za-z0-9._~@:+-]`.
- **Spec drift**: where the beta.16 prose, the beta.13-era OpenAPI snapshot
  and the SDK disagree, we follow prose > SDK > OpenAPI and document each
  decision in [docs/conformance.md](docs/conformance.md). Known SDK lag in
  beta.16: session ids (SDK still IA5String/1–32; prose says
  PrintableString/1–256 — we follow the prose).

## License

MPL-2.0 (see [LICENSE](LICENSE)) — the ecosystem default (polyproto-sdk,
sonata).
