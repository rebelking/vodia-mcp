import test from "node:test";
import assert from "node:assert/strict";
import { X509Certificate, createPrivateKey } from "node:crypto";
import { pretendAcme } from "./acme-helper.js";
import { issueCertificate } from "../acme-v1.js";

const dns = new Map(), acme = pretendAcme((name) => dns.get(name) || []);
const putTxt = async (name, value) => { dns.set(name, [value]); return async () => { dns.delete(name); }; };
test.before(async () => { await acme.listen(); Object.assign(process.env, { VODIA_MCP_ACME_DIRECTORY: acme.url(), VODIA_MCP_ACME_POLL_MS: "1", VODIA_MCP_DNS_PROPAGATION_TIMEOUT_MS: "1", VODIA_MCP_DNS_PROPAGATION_RESOLVERS: "127.0.0.1" }); });
test.after(() => acme.close());

test("a certificate is made for the name, with its own key and the intermediate", async () => {
  const made = await issueCertificate("pbx.example.com", { zone: "example.com", putTxt });
  assert.ok(new X509Certificate(made.certificate).checkPrivateKey(createPrivateKey(made.privateKey)));
  assert.equal(made.certificate.match(/BEGIN CERTIFICATE/g).length, 2);
  assert.match(acme.state.csrText, /DNS:pbx\.example\.com/); assert.match(acme.state.csrText, /CN ?= ?pbx\.example\.com/); assert.match(acme.state.csrText, /2048 bit/);
  assert.equal(dns.size, 0, "the check record is removed");
});
test("a name too long for a common name still works", async () => {
  const name = `${"a".repeat(60)}.${"b".repeat(20)}.example.com`;
  await issueCertificate(name, { zone: "example.com", putTxt }); assert.ok(acme.state.csrText.includes(`DNS:${name}`));
});
test("a failed check says why and still removes the record; a refusal is passed on", async () => {
  await assert.rejects(issueCertificate("pbx.example.com", { zone: "example.com", putTxt: async (name) => { dns.set(name, ["wrong"]); return async () => { dns.delete(name); }; } }), /could not check the name: Incorrect TXT record/);
  assert.equal(dns.size, 0);
  acme.state.refuse = "too many certificates already issued"; await assert.rejects(issueCertificate("pbx.example.com", { zone: "example.com", putTxt }), /refused: too many certificates/); acme.state.refuse = "";
});
