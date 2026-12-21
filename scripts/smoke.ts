// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

/**
 * End-to-end smoke test: boots the server on an ephemeral port with a fresh
 * temp data dir, then exercises the whole v0 slice:
 *
 *   well-known -> contact/capabilities -> server ID-Cert (self-signed, cache
 *   evidence) -> dev login -> PKCS#10 CSR (Ed25519, polyproto DN) -> ID-Cert
 *   issuance (verified against the server cert) -> RawR upload/read/ACL/
 *   modify/delete/usage -> session listing and revocation.
 *
 * Run: npm run smoke
 */

import "reflect-metadata";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as x509 from "@peculiar/x509";
import { X509Certificate, createPublicKey } from "node:crypto";

const OID_UID = "0.9.2342.19200300.100.1.1";
const OID_CN = "2.5.4.3";
const OID_DC = "0.9.2342.19200300.100.1.25";
const OID_SESSION = "0.9.2342.19200300.100.1.44";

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

async function generateCsr(fid: string, sessionId: string): Promise<{ csrPem: string; keys: CryptoKeyPair }> {
  const keys = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const localpart = fid.slice(0, fid.indexOf("@"));
  const domainLabels = fid.slice(fid.indexOf("@") + 1).split(":")[0]!.split(".");
  const csr = await x509.Pkcs10CertificateRequestGenerator.create({
    keys,
    name: new x509.Name([
      ...domainLabels.map((label) => ({ [OID_DC]: [{ ia5String: label }] })),
      { [OID_UID]: [fid] },
      { [OID_CN]: [localpart] },
      { [OID_SESSION]: [sessionId] },
    ]),
    signingAlgorithm: { name: "Ed25519" },
  });
  return { csrPem: csr.toString("pem"), keys };
}

async function main(): Promise<void> {
  const dataDir = mkdtempSync(join(tmpdir(), "cacophony-smoke-"));
  console.log(`\ncacophony smoke test (data: ${dataDir})\n`);

  const child = spawn("npx", ["tsx", "src/index.ts"], {
    cwd: join(import.meta.dirname, ".."),
    env: { ...process.env, CACOPHONY_DATA: dataDir, CACOPHONY_PORT: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout!.setEncoding("utf8");
  child.stderr!.setEncoding("utf8");

  try {
    const port = await waitForServer(child);
    const base = `http://127.0.0.1:${port}`;
    const core = `${base}/.p2/core/v1`;

    // --- discovery ---
    const wk = await fetch(`${base}/.well-known/polyproto-core`);
    const wkJson = (await wk.json()) as { api?: string; oidc_issuer?: string };
    check("well-known 200 with api + oidc_issuer", wk.status === 200 && (wkJson.api ?? "").endsWith("/.p2/core/") && Boolean(wkJson.oidc_issuer));

    const contact = await fetch(`${core}/contact`);
    const contactJson = (await contact.json()) as { mail?: string };
    check("contact 200 with mail", contact.status === 200 && typeof contactJson.mail === "string");

    const caps = await fetch(`${core}/capabilities`);
    const capsJson = (await caps.json()) as Array<{ extension?: { id?: string } }>;
    check(
      "capabilities 200 with core entry",
      caps.status === 200 && Array.isArray(capsJson) && capsJson.some((entry) => entry.extension?.id === "core"),
    );

    // --- server ID-Cert ---
    const serverCertResp = await fetch(`${core}/idcert/server`);
    const serverCertJson = (await serverCertResp.json()) as {
      idCertPem?: string;
      cacheNotValidBefore?: number;
      cacheNotValidAfter?: number;
      cacheSignature?: string;
    };
    check(
      "server ID-Cert: PEM + cache fields + 128-hex cacheSignature",
      serverCertResp.status === 200 &&
        (serverCertJson.idCertPem ?? "").startsWith("-----BEGIN CERTIFICATE-----") &&
        /^[0-9a-f]{128}$/.test(serverCertJson.cacheSignature ?? ""),
    );
    const serverCert = new X509Certificate(serverCertJson.idCertPem!);
    check("server ID-Cert: self-signature verifies", serverCert.verify(serverCert.publicKey));

    // --- dev login + ID-Cert issuance ---
    const loginResp = await fetch(`${base}/.p2/dev/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fid: "helena@cacophony.test", clientHint: "smoke-test" }),
    });
    const loginJson = (await loginResp.json()) as { hsat?: string; session?: { initialIdCertIssued?: boolean } };
    check("dev login: token + fresh session", loginResp.status === 200 && Boolean(loginJson.hsat) && loginJson.session?.initialIdCertIssued === false);
    const helenaToken = loginJson.hsat!;
    const auth = { Authorization: `Bearer ${helenaToken}` };

    const foreignLogin = await fetch(`${base}/.p2/dev/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fid: "someone@other.example" }),
    });
    check("dev login rejects foreign FIDs", foreignLogin.status === 403);

    const { csrPem, keys } = await generateCsr("helena@cacophony.test", "dev-session-1");
    const issueResp = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "text/plain" },
      body: csrPem,
    });
    const issueJson = (await issueResp.json()) as { idCert?: string; error?: string };
    check("ID-Cert issuance 201 with PEM", issueResp.status === 201 && (issueJson.idCert ?? "").startsWith("-----BEGIN CERTIFICATE-----"), issueJson.error);

    const actorCert = new X509Certificate(issueJson.idCert!);
    check(
      "actor ID-Cert: signed by server cert",
      actorCert.verify(serverCert.publicKey),
    );
    check(
      "actor ID-Cert: subject carries FID, local name and session id",
      actorCert.subject.includes("helena@cacophony.test") &&
        actorCert.subject.includes("helena") &&
        actorCert.subject.includes("dev-session-1"),
      actorCert.subject,
    );
    const csrSpki = await crypto.subtle.exportKey("spki", keys.publicKey);
    const csrKeyObject = createPublicKey({ key: Buffer.from(csrSpki), format: "der", type: "spki" });
    check("actor ID-Cert: public key matches CSR key", actorCert.publicKey.equals(csrKeyObject));

    const actorCertsResp = await fetch(`${core}/idcert/actor/helena@cacophony.test`);
    const actorCertsJson = (await actorCertsResp.json()) as Array<{ idCertPem?: string }>;
    check(
      "GET /idcert/actor returns cacheable cert array",
      actorCertsResp.status === 200 && Array.isArray(actorCertsJson) && actorCertsJson.length === 1 && (actorCertsJson[0]!.idCertPem ?? "").startsWith("-----BEGIN CERTIFICATE-----"),
    );

    const sessionsResp = await fetch(`${core}/sessions`, { headers: auth });
    const sessionsJson = (await sessionsResp.json()) as Array<{ initialIdCertIssued?: boolean; clientHint?: string }>;
    check(
      "session record shows initial ID-Cert consumed",
      sessionsResp.status === 200 && sessionsJson.some((s) => s.initialIdCertIssued === true && s.clientHint === "smoke-test"),
    );

    const badCsr = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: auth,
      body: "not a csr",
    });
    check("garbage CSR rejected with 400", badCsr.status === 400);

    // --- RawR ---
    const accessPublic = encodeURIComponent(JSON.stringify({ private: false, public: true }));
    const uploadResp = await fetch(`${core}/resource/hello.txt?resourceAccessProperties=${accessPublic}`, {
      method: "POST",
      headers: auth,
      body: "hello cacophony",
    });
    check("upload public resource 204", uploadResp.status === 204);

    const readResp = await fetch(`${core}/resource/hello.txt`);
    check(
      "anonymous read of public resource",
      readResp.status === 200 && (await readResp.text()) === "hello cacophony",
    );

    const dupResp = await fetch(`${core}/resource/hello.txt?resourceAccessProperties=${accessPublic}`, {
      method: "POST",
      headers: auth,
      body: "hello again",
    });
    check("duplicate RID rejected 409", dupResp.status === 409 && (await dupResp.json()).reason === "DUPLICATE_RID");

    const longRid = "a".repeat(65);
    const longResp = await fetch(`${core}/resource/${longRid}?resourceAccessProperties=${accessPublic}`, {
      method: "POST",
      headers: auth,
      body: "x",
    });
    const longJson = (await longResp.json()) as { reason?: string; charLimit?: number };
    check("65-char RID rejected 414 with charLimit 64", longResp.status === 414 && longJson.reason === "RID_TOO_LONG" && longJson.charLimit === 64);

    const accessPrivate = encodeURIComponent(JSON.stringify({ private: true, public: false }));
    const secretResp = await fetch(`${core}/resource/secret.txt?resourceAccessProperties=${accessPrivate}`, {
      method: "POST",
      headers: auth,
      body: "classified material",
    });
    check("upload private resource 204", secretResp.status === 204);

    const anonSecret = await fetch(`${core}/resource/secret.txt`);
    check("anonymous read of private resource is ambiguous 404", anonSecret.status === 404);

    const ownerSecret = await fetch(`${core}/resource/secret.txt`, { headers: auth });
    check("owner reads private resource", ownerSecret.status === 200 && (await ownerSecret.text()) === "classified material");

    const malteLogin = await fetch(`${base}/.p2/dev/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fid: "malte@cacophony.test" }),
    });
    const malteToken = ((await malteLogin.json()) as { hsat?: string }).hsat!;
    const malteSecret = await fetch(`${core}/resource/secret.txt`, {
      headers: { Authorization: `Bearer ${malteToken}` },
    });
    check("non-allowlisted local actor gets 404", malteSecret.status === 404);

    const modifyResp = await fetch(`${core}/resource/secret.txt`, {
      method: "PUT",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({ private: true, public: false, allowlist: ["malte@cacophony.test"] }),
    });
    const malteAfter = await fetch(`${core}/resource/secret.txt`, {
      headers: { Authorization: `Bearer ${malteToken}` },
    });
    check("allowlisted actor reads after PUT ACL", modifyResp.status === 204 && malteAfter.status === 200);

    const infoResp = await fetch(`${core}/resource/secret.txt/info/`, { headers: auth });
    const infoJson = (await infoResp.json()) as Array<{ resourceId?: string; size?: number }>;
    check(
      "resource info endpoint",
      infoResp.status === 200 && infoJson[0]?.resourceId === "secret.txt" && infoJson[0]?.size === "classified material".length,
    );

    const listResp = await fetch(`${core}/resource/resources`, { headers: auth });
    const listJson = (await listResp.json()) as Array<{ resourceInformation?: { resourceId?: string } }>;
    check(
      "resource list shows both uploads",
      listResp.status === 200 && listJson.length === 2 && listJson.some((i) => i.resourceInformation?.resourceId === "hello.txt"),
    );

    const usageResp = await fetch(`${core}/resource/usage`, { headers: auth });
    const usageJson = (await usageResp.json()) as { used?: number; limit?: number };
    check(
      "usage reports bytes",
      usageResp.status === 200 && usageJson.used === 15 + "classified material".length && (usageJson.limit ?? 0) > 0,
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
    check("delete: 204 then 404", deleteResp.status === 204 && afterDelete.status === 404);

    // --- session revocation ---
    const revokeResp = await fetch(`${core}/session`, { method: "DELETE", headers: auth });
    const afterRevoke = await fetch(`${core}/sessions`, { headers: auth });
    check("session revocation kills the token", revokeResp.status === 204 && afterRevoke.status === 401);

    console.log(`\nresult: ${passed} passed, ${failed} failed\n`);
    child.kill("SIGTERM");
    process.exit(failed > 0 ? 1 : 0);
  } finally {
    child.kill("SIGTERM");
    rmSync(dataDir, { recursive: true, force: true });
  }
}

main().catch((error) => {
  console.error("smoke test crashed:", error);
  process.exit(1);
});
