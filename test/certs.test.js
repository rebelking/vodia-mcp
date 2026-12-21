import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { X509Certificate } from "node:crypto";
import { covers, whyNotCovered, describeBundle, serverCerts, tenantsOf, checkTenants, leftovers, majorOf } from "../certs-v1.js";

const f = (name) => readFileSync(new URL(`./fixtures/certs/${name}`, import.meta.url), "utf8");
const root = new X509Certificate(f("ca.pem"));
const opts = { extraRoots: [root] };

test("a wildcard covers one level only, and says why when it does not", () => {
  assert.equal(covers("*.example.com", "pbx.example.com"), true);
  assert.equal(covers("*.example.com", "example.com"), false);
  assert.equal(covers("*.example.com", "a.pbx.example.com"), false);
  assert.match(whyNotCovered(["*.example.com"], "example.com"), /does not cover example\.com itself/);
  assert.match(whyNotCovered(["*.example.com"], "a.pbx.example.com"), /only one level/);
});

test("an uploaded wildcard without its intermediate is caught; with it, it is complete", () => {
  const alone = describeBundle(f("leaf.pem"), opts);
  assert.equal(alone.chain.status, "incomplete");
  assert.match(alone.problems.join(), /intermediate.*Test Intermediate.*missing/);
  const full = describeBundle(f("leaf.pem") + f("int.pem"), opts);
  assert.equal(full.chain.status, "complete");
  assert.equal(full.leaf.wildcard, true);
  assert.deepEqual(full.leaf.key, { type: "RSA", bits: 4096, curve: null });
  assert.match(full.warnings.join(), /expires in \d+ days/);
  const wrongOrder = describeBundle(f("int.pem") + f("leaf.pem"), opts);
  assert.equal(wrongOrder.chain.status, "complete");
  assert.match(wrongOrder.warnings.join(), /not in the usual order/);
});

test("a 4096-bit key fails before version 70 and is fine on 70", () => {
  assert.match(describeBundle(f("leaf.pem") + f("int.pem"), { ...opts, pbxMajor: 68 }).problems.join(), /only takes 2048-bit RSA/);
  assert.equal(describeBundle(f("leaf.pem") + f("int.pem"), { ...opts, pbxMajor: 70 }).problems.length, 0);
  assert.equal(majorOf("70.10 (Debian64)"), 70);
});

test("each tenant name is checked against the certificate the PBX would use; keys must match", () => {
  const list = { 1: { id: 1, type: "domain", subject: "*.example.com", cert: f("leaf.pem") + f("int.pem"), key: f("leaf.key") },
    2: { id: 2, type: "domain", subject: "old.gone.net", cert: f("leaf.pem"), key: f("other.key") },
    3: { id: 3, type: "client", subject: "Root", cert: f("ca.pem") } };
  const certs = serverCerts(list, opts);
  assert.equal(certs.length, 2);
  assert.equal(certs[0].keyMatchesCert, true);
  assert.equal(certs[1].keyMatchesCert, false);
  assert.match(certs[1].problems.join(), /private key on the PBX does not belong/);
  const tenants = tenantsOf({ 1: { name: "pbx.example.com", alias: ["pbx.example.com", "example.com"] } });
  const checks = checkTenants(tenants, certs);
  assert.equal(checks.find((c) => c.host === "pbx.example.com").status, "warn");
  const bare = checks.find((c) => c.host === "example.com");
  assert.equal(bare.status, "fail");
  assert.match(bare.problems.join(), /does not cover example\.com itself/);
  // Nothing secret comes back.
  assert.doesNotMatch(JSON.stringify(checks), /BEGIN|PRIVATE/);
});

test("a certificate for a tenant that no longer exists is reported as left over", () => {
  const list = { 1: { id: 9, type: "domain", subject: "gone.example.org", cert: f("leaf.pem") } };
  assert.equal(leftovers(tenantsOf([{ name: "pbx.other.com" }]), serverCerts(list, opts)).length, 1);
  assert.equal(leftovers(tenantsOf([{ name: "a.example.com" }]), serverCerts(list, opts)).length, 0);
});

import { checkUpload } from "../certs-v1.js";
test("a certificate to import is checked first: missing intermediate, password on the key, wrong key, wildcard fit", () => {
  const bad = checkUpload({ certificate: f("leaf.pem"), privateKey: f("leaf-enc.key"), host: "example.com", extraRoots: [root] });
  assert.equal(bad.status, "fail");
  assert.equal(bad.privateKey, "password-protected");
  assert.match(bad.problems.join(), /intermediate.*missing/);
  assert.match(bad.problems.join(), /password; the PBX does not accept/);
  assert.match(bad.problems.join(), /does not cover example\.com itself/);
  assert.equal(checkUpload({ certificate: f("leaf.pem") + f("int.pem"), privateKey: f("leaf-enc-trad.key"), extraRoots: [root] }).privateKey, "password-protected");
  assert.equal(checkUpload({ certificate: f("leaf.pem") + f("int.pem"), privateKey: f("other.key"), extraRoots: [root] }).privateKey, "does not match");
  const good = checkUpload({ certificate: f("leaf.pem") + f("int.pem"), privateKey: f("leaf.key"), host: "pbx.example.com", extraRoots: [root] });
  assert.equal(good.privateKey, "matches");
  assert.equal(good.problems.length, 0);
  assert.doesNotMatch(JSON.stringify(good), /PRIVATE|BEGIN/);
  assert.match(checkUpload({ certificate: "MII" + "A".repeat(400) }).problems.join(), /PEM text/);
});
