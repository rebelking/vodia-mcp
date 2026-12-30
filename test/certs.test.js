import test from "node:test";
import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { covers, whyNotCovered, describeBundle, serverCerts, tenantsOf, checkTenants, leftovers, majorOf } from "../certs-v1.js";
import { makeCerts } from "./certs-helper.js";

const files = makeCerts(), f = (name) => files[name];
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

test("a 4096-bit key fails on version 68 and is fine on 69 and 70", () => {
  assert.match(describeBundle(f("leaf.pem") + f("int.pem"), { ...opts, pbxMajor: 68 }).problems.join(), /only takes 2048-bit RSA/);
  assert.equal(describeBundle(f("leaf.pem") + f("int.pem"), { ...opts, pbxMajor: 70 }).problems.length, 0);
  assert.equal(describeBundle(f("leaf.pem") + f("int.pem"), { ...opts, pbxMajor: 69 }).problems.length, 0);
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

import { applyLive, listShape, certTextOf } from "../certs-v1.js";
const tenant = tenantsOf([{ name: "pbx.example.com" }]);
const liveOk = { reached: true, status: "ok", problems: [], warnings: [] };

test("the certificate is found whatever the field is called, also inside a wrapper or as bare base64", () => {
  const pem = f("leaf.pem") + f("int.pem"), bare = f("leaf.pem").replace(/-----[^-]+-----|\s/g, "");
  for (const row of [{ public: pem, private: f("leaf.key") }, { cert: pem, key: f("leaf.key") }, { data: { chain: pem, pk: f("leaf.key") } }]) {
    for (const list of [[{ id: 1, type: "domain", subject: "x", ...row }], { 1: { id: 1, type: "domain", subject: "x", ...row } }, { certs: [{ id: 1, type: "domain", subject: "x", ...row }] }]) {
      const [cert] = serverCerts(list, opts);
      assert.equal(cert.leaf.commonName, "*.example.com"); assert.equal(cert.keyMatchesCert, true);
      assert.equal(checkTenants(tenant, [cert])[0].status, "warn"); // expires in 20 days
    }
  }
  assert.ok(certTextOf({ public: bare }));
  assert.equal(certTextOf({ private: f("leaf.key"), other: f("leaf.key").replace(/-----[^-]+-----|\s/g, "") }), "");
});

test("a list without certificate text never says there is no certificate", () => {
  const list = { 1: { id: 1, type: "domain", subject: "pbx.example.com" }, 2: { id: 2, type: "domain", subject: "gone.example.org" }, 3: { id: 3, type: "client", subject: "Some Root" } };
  const certs = serverCerts(list, opts), check = () => checkTenants(tenant, certs)[0];
  assert.equal(applyLive(check(), liveOk).status, "ok"); assert.deepEqual(check().problems, []);
  const offline = applyLive(check(), { reached: false, status: "fail", problems: ["pbx.example.com has no DNS record"] });
  assert.equal(offline.status, "warn"); assert.deepEqual(offline.problems, []); assert.match(offline.warnings.join(), /no DNS record.*could not check/);
  assert.equal(applyLive(check()).status, "warn");
  assert.equal(applyLive(check(), { reached: true, status: "fail", problems: ["expired"], warnings: [] }).status, "fail");
  assert.deepEqual(leftovers(tenant, certs).map((c) => c.subject), ["gone.example.org"]);
  for (const unknown of [{}, [], { 1: "a", 2: "b" }]) { const c = applyLive(checkTenants(tenant, serverCerts(unknown, opts))[0], liveOk); assert.equal(c.status, "ok"); assert.deepEqual(c.problems, []); }
});

test("a name that is really missing from a readable list still fails, unless a good certificate is served", () => {
  const certs = serverCerts([{ id: 1, type: "domain", subject: "x", public: f("leaf.pem") + f("int.pem") }], opts), other = tenantsOf([{ name: "pbx.other.net" }]);
  assert.equal(applyLive(checkTenants(other, certs)[0], { reached: false, status: "fail", problems: ["no DNS record"] }).status, "fail");
  const served = applyLive(checkTenants(other, certs)[0], liveOk);
  assert.equal(served.status, "warn"); assert.deepEqual(served.problems, []);
});

test("the shape of the list holds field names and counts, never a value", () => {
  const shape = listShape([{ id: 7, type: "domain", subject: "secret.example.com", public: f("leaf.pem"), private: f("leaf.key") }]);
  assert.deepEqual(shape, { rows: 1, withCertificateText: 1, fields: { id: 1, type: 1, subject: 1, public: 1, private: 1 }, types: { domain: 1 } });
});

test("a name this server still remembers as missing is looked up again with public resolvers", async () => {
  const { liveCheck } = await import("../certs-v1.js"), asked = [];
  const none = await liveCheck("no-such-name.invalid", 443, { lookup: async (host) => { asked.push(host); return null; } });
  assert.deepEqual(asked, ["no-such-name.invalid"]); assert.match(none.problems[0], /has no DNS record/); assert.equal("noName" in none, false);
  const found = await liveCheck("no-such-name.invalid", 1, { lookup: async () => "127.0.0.1", timeoutMs: 2000 });
  assert.doesNotMatch(found.problems[0], /no DNS record/, "the address from the public resolver is used");
});

test("an upload gets one line per check, each naming its own mistake", () => {
  const chain = f("leaf.pem") + f("int.pem"), base = { certificate: chain, privateKey: f("leaf.key"), host: "pbx.example.com", pbxMajor: 70, extraRoots: [root] };
  const look = (change = {}) => { const r = checkUpload({ ...base, ...change }); return { ...r, of: (id) => r.checks.find((c) => c.id === id), failed: r.checks.filter((c) => c.status === "fail").map((c) => c.id) }; };
  const good = look(); assert.deepEqual(good.failed, []); assert.equal(good.checks.length, 11); assert.equal(good.of("dates").status, "warn");
  assert.ok(good.checks.every((c) => c.note && c.status !== "skipped"));
  const is = (change, failed, why) => { const r = look(change); assert.deepEqual(r.failed, failed, JSON.stringify(r.problems)); assert.match(r.problems.join(), why); assert.equal(r.status, "fail"); assert.doesNotMatch(JSON.stringify(r), /MII/); return r; };
  is({ certificate: f("leaf.pem") }, ["chain"], /Test Intermediate.*missing.*fullchain/);
  is({ certificate: f("int.pem") + f("leaf.pem") }, ["order"], /server certificate must come first/);
  is({ certificate: chain + f("int.pem") }, ["order"], /given twice/);
  is({ pbxMajor: 68 }, ["size"], /4096-bit.*version 68.*only takes 2048.*version 69 or newer/);
  assert.equal(look({ pbxMajor: 69 }).of("size").status, "ok"); assert.equal(look({ pbxMajor: null }).of("size").status, "warn");
  is({ privateKey: f("other.key") }, ["match"], /does not belong/);
  is({ privateKey: f("leaf-enc.key") }, ["password"], /password/);
  is({ host: "example.com" }, ["name"], /does not cover example\.com itself/);
  is({ now: Date.now() + 60 * 86_400_000 }, ["dates"], /expired on/);
  is({ now: Date.now() + 3300 * 86_400_000 }, ["dates"], /intermediate "Test Intermediate" expired/);
  const swapped = is({ certificate: f("leaf.key"), privateKey: chain }, ["file", "key"], /holds a private key.*holds a certificate/); assert.equal(swapped.of("chain").status, "skipped");
  is({ certificate: chain + f("leaf.key") }, ["file"], /also holds a private key/);
  is({ certificate: chain.trimEnd().slice(0, -40) }, ["file", "chain"], /only 1 of the 2/);
  is({ certificate: "-----BEGIN CERTIFICATE REQUEST-----\nx\n-----END CERTIFICATE REQUEST-----" }, ["file"], /request \(CSR\)/);
  is({ certificate: "-----BEGIN PKCS7-----\nx" }, ["file"], /P7B/); is({ certificate: "0\ufffd\u0003" }, ["file"], /binary/);
  is({ privateKey: "hello" }, ["key"], /could not be read/);
  is({ certificate: f("int.pem"), privateKey: f("int.key"), host: undefined }, ["use"], /no server certificate/);
  // A root that came along is harmless.
  assert.deepEqual(look({ certificate: chain + f("ca.pem") }).failed, []);
});

test("SHA-1, client-only, old-style names, ECDSA and small keys are caught", () => {
  const ca = (name) => checkUpload({ certificate: f(name) + f("int.pem"), privateKey: f(name.replace(".pem", ".key")), host: "pbx.example.com", pbxMajor: 70, extraRoots: [root] });
  const failed = (r) => r.checks.filter((c) => c.status === "fail").map((c) => c.id);
  assert.deepEqual(failed(ca("sha1.pem")), ["signature"]); assert.match(ca("sha1.pem").problems.join(), /SHA-1/);
  assert.deepEqual(failed(ca("client.pem")), ["use"]); assert.match(ca("cnonly.pem").warnings.join(), /Subject Alternative Name/); assert.deepEqual(failed(ca("cnonly.pem")), []);
  assert.deepEqual(failed(ca("ec.pem")), ["size"]); assert.match(ca("ec.pem").problems.join(), /--key-type rsa/); assert.deepEqual(failed(ca("small.pem")), ["size"]);
});
