// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

/**
 * End-to-end smoke + beta.15 conformance test: boots the server on an
 * ephemeral port with a fresh temp data dir, then exercises the whole v0
 * slice:
 *
 *   well-known (§3.1) -> contact/capabilities (§3.6) -> server ID-Cert with
 *   verifiable cacheSignature (§6.1.4) -> dev login (pending session, §4.2.1)
 *   -> PKCS#10 CSR (Ed25519, polyproto DN, §6.1.1) -> initial ID-Cert issuance
 *   with allowance consumption (§4.2.2.2) -> sensitive-action 401 gate (§4.3.1)
 *   -> same-key renewal (§6.1.3) -> key trial challenge strings (§4.2.2.1/§4.4)
 *   -> RawR upload/read/ACL/errors per the OpenAPI contract (§7.3.1) ->
 *   session listing and revocation.
 *
 * Run: npm run smoke
 */

import "reflect-metadata";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as x509 from "@peculiar/x509";
import { X509Certificate, createPublicKey, verify as verifySignature } from "node:crypto";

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

/** beta.15 §6.1.4: cacheSignature input = "{decimalSerial} {nvb} {nva}[ {invalidatedAt}]". */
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

    // --- discovery (beta.15 §3.1) ---
    const wk = await fetch(`${base}/.well-known/polyproto-core`);
    const wkJson = (await wk.json()) as { api?: string; oidc_discovery?: string };
    check(
      "well-known 200 with api + oidc_discovery (beta.15 §3.1 field name)",
      wk.status === 200 &&
        (wkJson.api ?? "").endsWith("/.p2/core/") &&
        typeof wkJson.oidc_discovery === "string" &&
        wkJson.oidc_discovery.length > 0,
      JSON.stringify(wkJson),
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

    // --- server ID-Cert with verifiable cacheSignature (beta.15 §6.1.4) ---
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
      "server ID-Cert: CA=true, pathlen=0, keyCertSign critical (beta.15 §6.1.1.2)",
      serverBc?.ca === true &&
        serverBc?.pathLength === 0 &&
        (serverKu?.usages & x509.KeyUsageFlags.keyCertSign) !== 0 &&
        serverBc?.critical === true,
      JSON.stringify(serverCertParsed.extensions.map((e) => ({ t: e.type, c: e.critical }))),
    );

    // --- dev login -> pending session (beta.15 §4.2.1) ---
    const loginResp = await fetch(`${base}/.p2/dev/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fid: "helena@cacophony.test", clientHint: "smoke-test" }),
    });
    const loginJson = (await loginResp.json()) as {
      hsat?: string;
      session?: { sessionId?: string | null; initialIdCertIssued?: boolean };
    };
    check(
      "dev login: token + pending session (sessionId null, allowance unused)",
      loginResp.status === 200 &&
        Boolean(loginJson.hsat) &&
        loginJson.session?.sessionId === null &&
        loginJson.session?.initialIdCertIssued === false,
      JSON.stringify(loginJson),
    );
    const helenaToken = loginJson.hsat!;
    const auth = { Authorization: `Bearer ${helenaToken}` };

    const foreignLogin = await fetch(`${base}/.p2/dev/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fid: "someone@other.example" }),
    });
    check("dev login rejects foreign FIDs", foreignLogin.status === 403);

    // --- initial ID-Cert issuance (beta.15 §4.2.2.2) ---
    const { csrPem, keys } = await generateCsr("helena@cacophony.test", "sess-helena-1");
    const issueResp = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "text/plain" },
      body: csrPem,
    });
    const issueJson = (await issueResp.json()) as { idCert?: string; error?: string };
    check(
      "initial ID-Cert issuance 201 with PEM",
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
      "actor ID-Cert: CA false/omitted, digitalSignature set, keyCertSign unset, critical (beta.15 §6.1.1.2)",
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
      "session record: session id bound from CSR uniqueIdentifier + serial (beta.15 §4.2.1)",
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

    // --- sensitive-action gate on additional issuance (beta.15 §4.3.1) ---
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
        sensitiveChallenge.max_auth_age === 120,
      JSON.stringify(sensitiveChallenge),
    );

    const sensitiveRetry = await fetch(`${core}/idcert`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "text/plain", "X-P2-Sensitive-Solution": "fake.jwt.token" },
      body: csrPem,
    });
    check("sensitive-action proof cannot be validated in v0 -> 403 (beta.15 §4.3.3)", sensitiveRetry.status === 403);

    // beta.15 prose route spelling for initial issuance
    const generateAlias = await fetch(`${core}/idcert/generate`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "text/plain" },
      body: csrPem,
    });
    check("POST /idcert/generate alias reaches the same gate", generateAlias.status === 401);

    // --- same-key renewal (beta.15 §6.1.3) ---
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

    // --- key trial challenge strings (beta.15 §4.2.2.1 + §4.4) ---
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
    check(
      "POST /session/auth: local actors do not use the foreign-server flow (400)",
      trialLocal.status === 400,
    );
    const trialForeign = await fetch(`${core}/session/auth`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signature: "a".repeat(128), fid: "you@other.example", serialNumber: 1 }),
    });
    check("POST /session/auth: foreign verification deferred (501, s2s milestone)", trialForeign.status === 501);

    // --- RawR (beta.15 §7.3.1 + OpenAPI error contract) ---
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

    // Prose-shaped resource URI (§7.3.1: /.p2/core/resource/<rid>)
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

    const malteLogin = await fetch(`${base}/.p2/dev/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fid: "malte@cacophony.test" }),
    });
    const malteToken = ((await malteLogin.json()) as { hsat?: string }).hsat!;
    const malteUpload = await fetch(`${core}/resource/hello.txt?resourceAccessProperties=${accessPublic}`, {
      method: "POST",
      headers: { Authorization: `Bearer ${malteToken}`, "Content-Type": "text/plain" },
      body: "malte hijack",
    });
    check(
      "upload to another actor's RID is ambiguous 404 (never DUPLICATE_RID)",
      malteUpload.status === 404,
    );

    const foreignUploadLogin = await fetch(`${base}/.p2/dev/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fid: "someone@other.example" }),
    });
    check("dev login rejects foreign FIDs (403)", foreignUploadLogin.status === 403);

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
      headers: { Authorization: `Bearer ${malteToken}` },
    });
    check(
      "delete: 204 then 404; deleting another actor's resource is ambiguous 404",
      deleteResp.status === 204 && afterDelete.status === 404 && deleteForeign.status === 404,
    );

    // --- session revocation (beta.15 §4.2.1) ---
    const revokeResp = await fetch(`${core}/session`, { method: "DELETE", headers: auth });
    const afterRevoke = await fetch(`${core}/sessions`, { headers: auth });
    check("session revocation kills the token synchronously", revokeResp.status === 204 && afterRevoke.status === 401);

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
