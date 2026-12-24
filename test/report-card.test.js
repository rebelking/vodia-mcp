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
