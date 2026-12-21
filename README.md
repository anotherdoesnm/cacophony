<!--
SPDX-FileCopyrightText: 2026 Cacophony contributors

SPDX-License-Identifier: MPL-2.0
-->

# cacophony

An independent, vibe-coded **polyproto-core home server** in TypeScript — with
working **RawR** (content-addressed resources with per-resource ACLs), which no
existing implementation ships yet (sonata has it on the roadmap, see its
implementation status table; josata targets the same spec).

The name: polyphony is many voices agreeing; cacophony is your own noise in
the mix. Your home, your rules, your noise.

> **Status: v0.2.0, milestone M0+conformance audit done.** Single-user
> oriented, not audited, spec is a beta and will change. Do not feed it your
> production identity yet.

## What works (and what does not)

Target: **polyproto-core v1.0-beta.15** (final state, prose of 2026-11-06),
cross-checked against the polyproto-sdk reference implementation and the
beta.15-era OpenAPI snapshot. The full requirement-by-requirement audit lives
in [docs/conformance.md](docs/conformance.md); this table is the short form:

| Area | Feature | Status |
| --- | --- | --- |
| Discovery | `GET /.well-known/polyproto-core` (`api` + `oidc_discovery`, beta.15 §3.1 field names) | ✓ |
| Discovery | `GET /.p2/core/v1/capabilities` (core entry, semver version) | ✓ |
| Discovery | `GET /.p2/core/v1/contact` | ✓ |
| Certificates | Server identity: Ed25519 root key + self-signed server ID-Cert (CA=true, pathlen=0, keyCertSign, critical), persisted | ✓ |
| Certificates | `POST /idcert` and `POST /idcert/generate` (beta.15 §4.2.2.2 spelling) — actor ID-Cert from PKCS#10 CSR; pDN validated (uid = FID, CN = localpart, DC = domain, uniqueIdentifier = session id); session ids validated (IA5, 1-32, unique per actor) | ✓ |
| Certificates | One initial ID-Cert per HSAT; second issuance = sensitive action → 401 `sensitive_action_required` challenge (§4.3.1); `X-P2-Sensitive-Solution` proofs rejected 403 until the IdP lands [M1] | ✓ |
| Certificates | Renewal `PUT /idcert` — same session id + same keying material enforced, superseded certs get `invalidatedAt` (§6.1.3) | ✓ |
| Certificates | `GET /idcert/server`, `GET /idcert/actor/{fid}` as `CacheableIDCert` with spec-exact `cacheSignature` (Ed25519 over `"{serial} {nvb} {nva}[ {inv}]"`, decimal serial, hex) and u64-as-string timestamps (§6.1.4) | ✓ |
| Certificates | Cert lifetime default 60 days (§6.1.3 SHOULD) | ✓ |
| Sessions | Pending session records: `sessionId`/`idCertSerial` null until first cert binds them from the CSR (§4.2.1); rejected CSRs do not consume the allowance | ✓ |
| Sessions | `GET /sessions`, `DELETE /session`, `DELETE /session/{sessionId}` | ✓ |
| Sessions | Key trials: `GET /session/auth` issues JCS challenge strings (§4.4), transparency registry `GET /keytrial/{fid}` | ✓ |
| Sessions | `POST /session/auth` completion for foreign actors | ✗ (501 until outbound s2s, M2) |
| Sessions | **Dev login** `POST /.p2/dev/login` (bearer HSAT stand-in) | ✓ (not in spec — replaced by witnessed OIDC in M1) |
| Sessions | OIDC witnessed authorization code flow, SCIM, device grant, bots | ✗ (M1/M2/M3) |
| RawR | `POST /resource/{rid}` — upload, client-chosen RID (charLimit configurable, 414 `RID_TOO_LONG`), required Content-Length (411), quota (413 `TOO_LARGE` + `remainingStorageBytes`), dedup by sha-256, `UPLOAD_FORBIDDEN` for foreign FIDs | ✓ |
| RawR | `GET /resource/{rid}` — anonymous read of public resources; ambiguous 404 for private (read/info/upload-to-foreign-RID/delete all leak nothing) | ✓ |
| RawR | `PUT /resource/{rid}` (ACL modify), `DELETE`, `GET /resource/{rid}/info/`, `GET /resource/resources` (`limit` default 50, `sort` SizeAsc/SizeDesc/NewestFirst/OldestFirst), `GET /resource/usage` | ✓ (previews not generated) |
| RawR | ACL semantics: public / private / allowlist / denylist (FIDs and bare instance domains, deny beats allow, fail closed) | ✓ |
| RawR | Prose resource URI `/.p2/core/resource/<rid>` (no version segment) mounted alongside the OpenAPI paths | ✓ |
| Gateway | WebSocket/MQTT realtime events | ✗ (in-memory event bus seam provided) |
| Federation | s2s key trial verification, migration/export (§7.1-§7.3.2), services, abuse | ✗ (M2/M3) |

Cryptography: Ed25519 via Node WebCrypto; CSR parsing via pkijs; certificate
generation via `@peculiar/x509`. The pDN profile follows
[polyproto-sdk](https://codeberg.org/polyphony/polyproto-sdk) (`src/lib.rs` OID
constants, `src/types/pdn.rs` DN rules, `src/certs/idcerttbs/types.rs`
capabilities): actor certs get `BasicConstraints CA:FALSE` (critical) +
`KeyUsage digitalSignature` (critical); the server cert is the domain CA
(`CA:TRUE, pathLen 0`, `keyCertSign`). Issued certificates are
openssl-parseable (checked).

## Why not RawR-as-files?

RawR resources are **content-addressed** (sha-256) but addressed by a
**client-chosen RID** — a stable name that survives content updates, with ACLs
per resource (not per directory tree like WebDAV). That is the piece Reprise
(a Nextcloud-like personal cloud on polyproto) needs and nothing else
provides today.

## Quickstart

```sh
npm install
cp cacophony.example.toml cacophony.toml   # edit domain/port/mail
npm run dev                                # serves http://127.0.0.1:8477
npm run smoke                              # 46-check end-to-end beta.15 conformance test
```

Try it by hand:

```sh
# discovery
curl -s localhost:8477/.well-known/polyproto-core

# dev session (v0 only)
curl -s -X POST localhost:8477/.p2/dev/login \
  -H 'Content-Type: application/json' \
  -d '{"fid":"helena@cacophony.test"}'

# upload a public resource (RID chosen by the client!)
curl -s -X POST "localhost:8477/.p2/core/v1/resource/hello.txt?resourceAccessProperties=$(printf '{"private":false,"public":true}' | jq -sRr @uri)" \
  -H "Authorization: Bearer $HSAT" \
  --data-binary 'hello cacophony'

# anonymous read
curl -s localhost:8477/.p2/core/v1/resource/hello.txt
```

Run it under Bun too: `bun run src/index.ts` (Hono + @hono/node-server are
Bun-compatible).

## Storage layout

```
data/
├── identity.json     # server key (JWK) + server ID-Cert (0600, unencrypted — TODO)
├── sessions.json     # session records + tokens
├── resources.json    # RID -> {sha256, size, owner, ACL}
└── blobs/<sha256>    # content-addressed blobs, deduplicated
```

SQLite is the planned replacement for the JSON metadata files; blob storage
stays content-addressed.

## Roadmap

- **M1**: real OIDC issuer (witnessed authorization code flow, PKCE S256),
  HSAT issuance after witnessing the exchange, sensitive-action ID token
  validation (`X-P2-Sensitive-Solution`), drop the dev login.
- **M2**: outbound s2s cert fetching + `POST /session/auth` completion,
  SCIM provisioning, device authorization grant, SQLite metadata.
- **M3**: gateway events over the event-bus seam (MQTT upstream proposal
  pending — see polyphony discussions), RawR redirects (308), previews,
  export/import (§7.3.2), migration redirects.
- **Conformance**: run [stimmgabel](https://codeberg.org/polyphony/stimmgabel)
  against issued certs/signatures; re-audit on every spec bump (the published
  docs are already at beta.16 — session ids switch IA5String → PrintableString,
  "persona" → "profile"; tracked for the next audit).

## Design notes / known limitations (v0.2.0)

- **Dev login is not authentication.** It exists so the rest of the slice is
  testable before the IdP lands. Bearer tokens are opaque 32-byte randoms;
  every HSAT authorizes exactly one initial ID-Cert.
- **Server private key is stored unencrypted** (JWK, 0600). Fine for a
  skeleton on your own box; fix before multi-user.
- **Certificate serials** are random-but-safe-integer (53 bits) + counter —
  small enough for exact JSON numbers in `SessionRecord.idCertSerial`, unique
  per server. Revocation list does not exist yet (supersession via
  `invalidatedAt` works).
- **RawR**: neither public nor private defaults to *private* (fail closed).
  `Content-Length` must match the body (400 on mismatch, 411 when absent).
  RID charset is conservative `[A-Za-z0-9._~@:+-]`.
- **Spec drift**: where the beta.15 prose, the beta.13-era OpenAPI snapshot
  and the SDK disagree, we follow prose > SDK > OpenAPI and document each
  decision in [docs/conformance.md](docs/conformance.md).

## License

MPL-2.0 is the ecosystem default (polyproto-sdk, sonata) — pick it unless you
have a reason not to. Not yet added to the repo; do it before your first push.
