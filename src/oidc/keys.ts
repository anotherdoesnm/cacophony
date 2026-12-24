// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { loadOrCreateSecret } from "../keyvault.js";

/** JWK with OKP/Ed25519 parameters; `d` present only in the private form. */
export interface OidcKeyJwk extends Record<string, unknown> {
  kty: "OKP";
  crv: "Ed25519";
  x: string;
  d?: string;
}

interface StoredOidcKey {
  privateKeyJwk: OidcKeyJwk;
  publicKeyJwk: OidcKeyJwk;
  kid: string;
  createdAt: number;
}

const KEY_FILE = "oidc_key.json";

export interface OidcSigningKey {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  /** Key id advertised in ID token headers and the JWKS. */
  kid: string;
}

/**
 * Ed25519 signing key for the embedded OIDC provider, persisted at
 * data/oidc_key.json. Kept separate from the server identity key
 * (identity.json) on purpose: the CA key signs ID-Certs, this key signs
 * OIDC JWTs — different lifetimes, different rotation, revocation of one
 * must not force the other.
 *
 * v0.10.0: encrypted at rest (AES-256-GCM + scrypt, src/keyvault.ts) when a
 * passphrase is provided; a legacy plaintext oidc_key.json is migrated in
 * place (kid unchanged); passphrase === null only in the documented dev
 * opt-out mode.
 */
export async function ensureOidcKey(dataDir: string, passphrase: string | null): Promise<OidcSigningKey> {
  mkdirSync(dataDir, { recursive: true });
  const path = join(dataDir, KEY_FILE);

  const { value: stored, created, migrated } = await loadOrCreateSecret<StoredOidcKey>({
    path,
    fileName: KEY_FILE,
    passphrase,
    create: async () => {
      const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
        "sign",
        "verify",
      ])) as CryptoKeyPair;
      const privateJwk = (await crypto.subtle.exportKey("jwk", pair.privateKey)) as OidcKeyJwk;
      const publicJwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as OidcKeyJwk;
      const kid = await keyId(publicJwk);
      return { privateKeyJwk: privateJwk, publicKeyJwk: publicJwk, kid, createdAt: Date.now() };
    },
  });
  if (created) {
    console.log(`[oidc] generated new Ed25519 signing key (kid ${stored.kid})`);
  }
  if (migrated) {
    console.log(`[keyvault] oidc_key.json migrated to an encrypted envelope (kid unchanged)`);
  }

  const privateKey = await crypto.subtle.importKey("jwk", stored.privateKeyJwk, { name: "Ed25519" }, true, [
    "sign",
  ]);
  const publicKey = await crypto.subtle.importKey("jwk", stored.publicKeyJwk, { name: "Ed25519" }, true, [
    "verify",
  ]);
  return { privateKey, publicKey, kid: stored.kid };
}

/** RFC 7638-style thumbprint of the public JWK, hex (kept short for headers). */
async function keyId(publicJwk: OidcKeyJwk): Promise<string> {
  const canonical = JSON.stringify({ crv: publicJwk.crv, kty: publicJwk.kty, x: publicJwk.x });
  return createHash("sha256").update(canonical).digest("hex").slice(0, 16);
}

/** Public JWKS document for /.well-known/jwks.json. */
export function jwksDocument(publicJwk: OidcKeyJwk, kid: string): { keys: Array<Record<string, unknown>> } {
  return {
    keys: [
      {
        kty: "OKP",
        crv: "Ed25519",
        x: publicJwk.x,
        use: "sig",
        alg: "EdDSA",
        kid,
      },
    ],
  };
}

export async function exportPublicJwk(publicKey: CryptoKey): Promise<OidcKeyJwk> {
  return (await crypto.subtle.exportKey("jwk", publicKey)) as OidcKeyJwk;
}
