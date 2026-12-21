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

> **Status: v0 skeleton, milestone M0 done.** Single-user oriented, not
> audited, spec is a beta and will change. Do not feed it your production
> identity yet.

## What works (and what does not)

Snapshot against [polyproto-core v1.0-beta.13 OpenAPI](https://codeberg.org/polyphony/typespec-openapi)
(built from `polyproto/core`), mirroring the honest-table style sonata uses:

| Area | Feature | Status |
| --- | --- | --- |
| Discovery | `GET /.well-known/polyproto-core` (`api` + `oidc_issuer`) | ✓ |
| Discovery | `GET /.p2/core/v1/capabilities` (core entry) | ✓ |
| Discovery | `GET /.p2/core/v1/contact` | ✓ |
| Certificates | Server identity: Ed25519 root key + self-signed server ID-Cert, persisted | ✓ |
| Certificates | `POST /idcert` — actor ID-Cert from PKCS#10 CSR (signature verified, pDN validated: uid = FID, CN = localpart, DC = domain labels, uniqueIdentifier = session id; capabilities assigned by server) | ✓ |
| Certificates | `GET /idcert/server`, `GET /idcert/actor/{fid}` as `CacheableIDCert` | ✓ (cache canonicalization is v0-approximate, TODO §6.4.1) |
| Certificates | Renewal (`PUT /idcert`), revocation, key rotation | ✗ |
| Sessions | Session records per spec `SessionRecord` model, `initialIdCertIssued` bookkeeping | ✓ |
| Sessions | `GET /sessions`, `DELETE /session`, `DELETE /session/{sessionId}` | ✓ |
| Sessions | **Dev login** `POST /.p2/dev/login` (bearer HSAT stand-in) | ✓ (not in spec — replaced by OIDC in M1) |
| Sessions | OIDC witnessed authorization code flow (real IdP) | ✗ (M1) |
| Sessions | Foreign-server auth (key trials `GET/POST /session/auth`), SCIM, device grant, bots | ✗ |
| RawR | `POST /resource/{rid}` — upload, client-chosen RID (≤ 64 chars), required Content-Length, quota, dedup by sha-256 | ✓ |
| RawR | `GET /resource/{rid}` — anonymous read of public resources; ambiguous 404 for private | ✓ |
| RawR | `PUT /resource/{rid}` (ACL modify), `DELETE /resource/{rid}`, `GET /resource/{rid}/info/`, `GET /resource/resources`, `GET /resource/usage` | ✓ (`sort`/`previews` ignored) |
| RawR | ACL semantics: public / private / allowlist / denylist (FIDs and bare instance domains) | ✓ |
| RawR | Redirects on root change (308), preview generation | ✗ |
| Gateway | WebSocket/MQTT realtime events | ✗ (in-memory event bus seam provided) |
| Federation | s2s auth, foreign FID resolution, migration/export | ✗ |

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
npm run smoke                              # 29-check end-to-end test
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

- **M1**: real OIDC issuer (witnessed authorization code flow), HSAT/RSAT,
  sensitive-action challenge flow; drop the dev login.
- **M2**: key trials (foreign server auth), RawR redirects (308), previews,
  renewal/revocation; SQLite metadata.
- **M3**: gateway events over the event-bus seam (MQTT upstream proposal
  pending — see polyphony discussions), federation-lite (foreign FID resolve).
- **Conformance**: run [stimmgabel](https://codeberg.org/polyphony/stimmgabel)
  against issued certs/signatures; align cache-signature canonicalization
  with spec §6.4.1; DC encoding already IA5String.

## Design notes / known limitations (v0)

- **Dev login is not authentication.** It exists so the rest of the slice is
  testable before the IdP lands. Bearer tokens are opaque 32-byte randoms.
- **Cache signature canonicalization is approximate**: `cacophony-cache-v1 | sha256(idCertPem) | cacheNotValidBefore | cacheNotValidAfter`, hex-encoded
  Ed25519. The spec's exact canonicalization is TODO.
- **Server private key is stored unencrypted** (JWK, 0600). Fine for a
  skeleton on your own box; fix before multi-user.
- **Certificate serials** are 64 random bits + 32-bit counter, unique per
  server; revocation list does not exist yet.
- **RawR**: neither public nor private defaults to *private* (fail closed).
  `Content-Length` must match the body (411 otherwise). RID charset is
  conservative `[A-Za-z0-9._~@:+-]`.
- Spec churn: built against v1.0-beta.13 OpenAPI (newest published); the spec
  is at v1.0-beta.15. Route shapes are isolated in `src/routes/` to absorb
  changes.

## License

MPL-2.0 is the ecosystem default (polyproto-sdk, sonata) — pick it unless you
have a reason not to. Not yet added to the repo; do it before your first push.
