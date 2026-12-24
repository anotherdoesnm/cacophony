import "reflect-metadata";
import * as x509 from "@peculiar/x509";
import { ensureServerIdentity } from "../src/idcert/ca.js";
import { issueActorIdCert } from "../src/idcert/issue.js";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const keys = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
const csr = await x509.Pkcs10CertificateRequestGenerator.create({
  keys,
  name: new x509.Name([
    { "0.9.2342.19200300.100.1.25": [{ ia5String: "cacophony" }] },
    { "0.9.2342.19200300.100.1.25": [{ ia5String: "test" }] },
    { "0.9.2342.19200300.100.1.1": ["helena@cacophony.test"] },
    { "2.5.4.3": ["helena"] },
    { "0.9.2342.19200300.100.1.44": ["dev-session-1"] },
  ]),
  signingAlgorithm: { name: "Ed25519" },
});
const dataDir = mkdtempSync(join(tmpdir(), "cacophony-openssl-"));
const identity = await ensureServerIdentity(dataDir, "cacophony.test", null);
const issued = await issueActorIdCert(identity, csr.toString("pem"), "cacophony.test", { validityDays: 365 });
console.log(issued.pem);
