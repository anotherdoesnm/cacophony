// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { mkdirSync } from "node:fs";
import { join } from "node:path";
import * as x509 from "@peculiar/x509";
import { homeServerDn } from "./dn.js";
import { loadOrCreateSecret } from "../keyvault.js";

export interface ServerIdentity {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  /** Self-signed server ID-Cert, PEM. Acts as the domain CA for actors. */
  certPem: string;
  /** Serial number (hex, no leading zeros) of the server ID-Cert. */
  certSerial: string;
  /** Monotonic serial counter for issued certificates. */
  nextSerial: () => string;
}

interface StoredIdentity {
  privateKeyJwk: JsonWebKey;
  publicKeyJwk: JsonWebKey;
  certPem: string;
  certSerial: string;
  serialCounter: number;
  createdAt: number;
}

const IDENTITY_FILE = "identity.json";

function newSerial(counter: number): string {
  // Random high bits + counter in the low bits for uniqueness. The result
  // stays within Number.isSafeInteger (53 bits) so that SessionRecord
  // idCertSerial and KeyTrial serialNumber can be exact JSON numbers.
  const random = new Uint32Array(1);
  crypto.getRandomValues(random);
  const high = random[0]! & 0x1fffff; // 21 bits
  const serial = (BigInt(high) << 32n) | BigInt(counter >>> 0);
  return serial.toString(16);
}

/** Decimal string of a hex serial — the form used in cacheSignature input (beta.15 §6.1.4). */
export function serialDecimal(serialHex: string): string {
  return BigInt(`0x${serialHex}`).toString(10);
}

/**
 * Load the server identity from disk or create it on first boot.
 *
 * v0.10.0: the private key is stored encrypted at rest (AES-256-GCM +
 * scrypt, see src/keyvault.ts) whenever a passphrase is provided; a legacy
 * plaintext identity.json is migrated in place on the first boot with a
 * passphrase — the cert, its serial and all issued certs stay unchanged.
 * Passphrase === null reaches here only in the documented dev opt-out mode
 * (CACOPHONY_KEY_PASSPHRASE_UNENCRYPTED=1), where keys stay plaintext.
 */
export async function ensureServerIdentity(
  dataDir: string,
  domain: string,
  passphrase: string | null,
): Promise<ServerIdentity> {
  mkdirSync(dataDir, { recursive: true });
  const path = join(dataDir, IDENTITY_FILE);

  const { value: stored, created, migrated } = await loadOrCreateSecret<StoredIdentity>({
    path,
    fileName: IDENTITY_FILE,
    passphrase,
    create: async () => {
      const keys = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
        "sign",
        "verify",
      ])) as CryptoKeyPair;
      const serial = newSerial(1);
      const now = new Date();
      const notAfter = new Date(now.getTime() + 10 * 365 * 24 * 3600 * 1000);
      const cert = await x509.X509CertificateGenerator.createSelfSigned({
        keys,
        serialNumber: serial,
        name: new x509.Name(homeServerDn(domain)),
        notBefore: new Date(now.getTime() - 5 * 60 * 1000),
        notAfter,
        extensions: [
          new x509.BasicConstraintsExtension(true, 0, true),
          new x509.KeyUsagesExtension(
            x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.digitalSignature,
            true,
          ),
        ],
      });
      return {
        privateKeyJwk: await crypto.subtle.exportKey("jwk", keys.privateKey),
        publicKeyJwk: await crypto.subtle.exportKey("jwk", keys.publicKey),
        certPem: cert.toString("pem"),
        certSerial: serial,
        serialCounter: 1,
        createdAt: Date.now(),
      };
    },
  });
  if (created) {
    console.log(`[identity] generated new server identity for ${domain} (serial ${stored.certSerial})`);
  }
  if (migrated) {
    console.log(`[keyvault] identity.json migrated to an encrypted envelope (cert/serial unchanged)`);
  }

  const privateKey = await crypto.subtle.importKey("jwk", stored.privateKeyJwk, { name: "Ed25519" }, true, [
    "sign",
  ]);
  const publicKey = await crypto.subtle.importKey("jwk", stored.publicKeyJwk, { name: "Ed25519" }, true, [
    "verify",
  ]);

  return {
    privateKey,
    publicKey,
    certPem: stored.certPem,
    certSerial: stored.certSerial,
    nextSerial: () => {
      stored.serialCounter += 1;
      return newSerial(stored.serialCounter);
    },
  };
}

export async function signBytes(privateKey: CryptoKey, data: Uint8Array): Promise<Uint8Array> {
  const signature = await crypto.subtle.sign("Ed25519", privateKey, data as BufferSource);
  return new Uint8Array(signature);
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}
