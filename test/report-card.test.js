import test from "node:test";
import assert from "node:assert/strict";
import { withReport, registrationsReport, provisioningReport, reportLines } from "../receipt.js";

const ok = (data) => ({ structuredContent: { data, meta: { domain: "demo1" } }, content: [{ type: "text", text: "Done." }] });

test("registrations report lists each phone and keeps the tool's data an array", () => {
  const data = [{ user: "2004", ua: "Yealink SIP-T44W", adr: "tls:1.2.3.4:5", duration: 293 }, { user: "2001", ua: "Chrome", duration: 85336 }];
  const done = withReport(ok(data), registrationsReport("demo1", data));
  const r = done.structuredContent.meta.receipt;
  assert.equal(r.kind, "report");
  assert.equal(r.outcome, "done");
  assert.equal(r.rows.length, 2);
  assert.match(r.headline, /2 registrations on demo1/);
  assert.ok(Array.isArray(done.structuredContent.data), "data keeps its shape");
  assert.match(done.content[0].text, /REPORT FOR THE ADMINISTRATOR/);
  assert.equal(done._meta.ui.resourceUri, "ui://vodia/change-receipt/v1/mcp-app.html");
});

test("an empty registration list is a check, not a success", () => {
  const done = withReport(ok([]), registrationsReport("demo1", []));
  assert.equal(done.structuredContent.meta.receipt.outcome, "unchecked");
  assert.match(done.structuredContent.meta.receipt.headline, /Nothing is registered on demo1/);
});

test("provisioning report says when a phone has not fetched its settings", () => {
  const none = withReport(ok({ count: 0, pairing: 3585, history: [] }), provisioningReport("demo1", "0C383E15C577", { count: 0, pairing: 3585, history: [] }));
  assert.equal(none.structuredContent.meta.receipt.outcome, "unchecked");
  assert.match(none.structuredContent.meta.receipt.headline, /has not fetched its settings yet/);
  const some = withReport(ok({ history: [{ id: 1 }, { id: 2 }], pairing: 2 }), provisioningReport("demo1", "AA", { history: [{ id: 1 }, { id: 2 }], pairing: 2 }));
  assert.equal(some.structuredContent.meta.receipt.outcome, "done");
});

test("a failed result gets no report and is returned as it was", () => {
  const failed = { isError: true, content: [{ type: "text", text: "no" }] };
  assert.equal(withReport(failed, { title: "x", headline: "y", rows: [] }), failed);
});

test("more than 25 rows are cut in the plain-text lines only", () => {
  const rows = Array.from({ length: 30 }, (_, i) => ({ label: `Row ${i}`, status: "ok" }));
  const lines = reportLines({ title: "T", headline: "H", tenant: "d", rows });
  assert.match(lines, /and 5 more/);
});

import { genericReport } from "../receipt.js";

test("generic report: a list becomes one row per item and hides secrets", () => {
  const r = genericReport("List trunks", "demo1", [{ name: "Main", host: "sip.example.com", password: "hunter2", disabled: "false" }, { name: "Backup", host: "b.example.com" }]);
  assert.equal(r.rows.length, 2);
  assert.equal(r.rows[0].label, "Main");
  assert.match(r.rows[0].note, /Host: sip\.example\.com/);
  assert.ok(!JSON.stringify(r).includes("hunter2"), "secret never shown");
  assert.match(r.headline, /2 found/);
});

test("generic report: an empty list is a check, an object becomes fields, a too-large answer says so", () => {
  assert.equal(genericReport("List queues", "demo1", []).outcome, "unchecked");
  const o = genericReport("System status", null, { version: "70.3", calls: 2, tenants: [1, 2, 3], secret_key: "x" });
  assert.deepEqual(o.rows.map((r) => r.label), ["Version", "Calls", "Tenants"]);
  assert.equal(o.rows[2].note, "3 items");
  assert.equal(genericReport("X", "d", { truncated: true }).outcome, "unchecked");
});

test("generic report: long lists stop at 50 rows and say how many are left", () => {
  const r = genericReport("List extensions", "d", Array.from({ length: 60 }, (_, i) => ({ name: String(i) })));
  assert.equal(r.rows.length, 51);
  assert.equal(r.rows.at(-1).label, "10 more");
});

import { privacySafeAuditValue } from "../admin.js";

test("a key inside a script never shows in a receipt value, before or after being cut short", () => {
  const key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
  const script = `// Hotel assistant\n'use strict'\n\nvar secret = "${key}"\n\nvar agent = { "name": "x" }\n`;
  const shown = privacySafeAuditValue("content", script);
  assert.ok(!String(shown).includes("sk-proj-AbCd"), "no part of the key");
  assert.ok(!String(shown).includes("0123456789"), "no part of the key");
  assert.match(String(shown), /REDACTED/);
  assert.match(String(shown), /Hotel assistant/, "the rest of the script is still readable");
  assert.equal(privacySafeAuditValue("content", `var secret = "__VODIA_MCP_AI_KEY__"`).includes("__VODIA"), false);
});

import { tenantsReport } from "../receipt.js";

test("tenants are shown by name, not by the PBX's row number", () => {
  const data = { 1: { name: "main.example.com", display: "Main office", alias: ["main.example.com", "sbc.example.com"], country: "1", area: "" }, 89: { name: "test.example.com", display: "test.example.com", alias: ["test.example.com"] }, 104: { name: "bare.example.com" } };
  const r = tenantsReport(data);
  assert.deepEqual(r.rows.map((row) => row.label), ["Main office", "test.example.com", "bare.example.com"]);
  assert.equal(r.rows[0].note, "main.example.com \u00b7 also sbc.example.com");
  assert.equal(r.rows[1].note, undefined, "the address is not said twice");
  assert.equal(r.headline, "3 tenants on this PBX.");
  assert.equal(tenantsReport({}).outcome, "unchecked");
  assert.equal(tenantsReport([{ name: "a.example.com" }]).rows[0].label, "a.example.com");
  const many = tenantsReport(Object.fromEntries(Array.from({ length: 60 }, (_, n) => [n + 1, { name: `t${n}.example.com` }])));
  assert.equal(many.rows.at(-1).label, "10 more"); assert.match(many.headline, /60 tenants/);
});

test("generic report: a numbered object is a list, named after each item", () => {
  const r = genericReport("List certificates", null, { 1: { name: "Main", host: "a" }, 7: { color: "red", secret: "hunter2" } });
  assert.deepEqual(r.rows.map((row) => row.label), ["Main", "7"], "the number is used only when there is no name");
  assert.match(r.rows[1].note, /Color: red/); assert.match(r.headline, /2 found/);
  assert.ok(!JSON.stringify(r).includes("hunter2"));
  const settings = genericReport("Settings", null, { 1: "on", 2: "off" });
  assert.deepEqual(settings.rows.map((row) => row.label), ["1", "2"], "plain numbered values stay as they are");
});
