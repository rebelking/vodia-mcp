import test from "node:test";
import assert from "node:assert/strict";
import { alertsReport, buttonsReport, certificatesReport, certificateUploadReport, changeHistoryReport, findExtensionReport, outagesReport, pbxLogReport, routeReport, voiceAgentReport, watchListReport } from "../reports-v1.js";
import { withReport } from "../receipt.js";
import { summarize } from "../outage-log-v1.js";
import { summarize as alerts } from "../alert-log-v1.js";

const D = "one.example.com", at = "2026-12-28T05:01:42.000Z", now = Date.parse("2026-12-28T06:00:00Z");
const outage = (day, extra = {}) => ({ id: `p${day}`, kind: "phone", domain: D, name: "extension 2039 (Grandstream)", start: `2026-12-${day}T05:01:00Z`, end: `2026-12-${day}T05:02:00Z`, how: "back", ...extra });

// Every report must be something the card can draw: rows with a label, a known status and short text.
const drawn = (report) => {
  const done = withReport({ structuredContent: { data: {}, meta: {} }, content: [{ type: "text", text: "x" }] }, report).structuredContent.meta.receipt;
  assert.ok(report.title && report.headline && done.rows.length);
  for (const row of done.rows) { assert.ok(row.label); assert.ok(["ok", "bad", "unchecked"].includes(row.status), row.status); assert.ok(!/undefined|null|NaN|\[object/.test(`${row.label} ${row.note ?? ""}`), JSON.stringify(row)); assert.ok(String(row.note ?? "").length <= 500); }
  assert.ok(!/undefined|NaN/.test(report.headline));
  return done;
};

test("outages: nothing is green, still down is red, and a phone that keeps dropping is pointed out", () => {
  assert.equal(drawn(outagesReport(D, summarize([], { now }))).outcome, "done");
  assert.equal(drawn(outagesReport(D, summarize([outage(28, { how: "open", end: null })], { now }))).outcome, "failed");
  const often = drawn(outagesReport(null, summarize([outage(26), outage(27), outage(28)], { days: 7, now })));
  assert.equal(often.outcome, "unchecked"); assert.equal(often.rows[0].label, "Keeps dropping"); assert.match(often.rows[0].note, /2039.*3 times/);
  assert.match(often.rows[1].note, /Dec 28, 05:01 UTC/);
});

test("watch list says who raises an alert, when and where it goes", () => {
  const r = drawn(watchListReport({ phones: "listed", wait: 5, listed: [{ domain: D, extension: "2039", wait: 3 }], ignored: [{ domain: "*", extension: "9" }], sendTo: "both", speed: "normal", quiet: { from: "23:55", to: "00:10", zone: "UTC" } }));
  assert.match(r.headline, /Only 1 phone on the list/);
  assert.match(JSON.stringify(r.rows), /2039 on one\.example\.com after 3 min/); assert.match(JSON.stringify(r.rows), /9 on every tenant/);
});

test("PBX log: newest line first, notes on top, and a long log is cut on the card only", () => {
  const lines = Array.from({ length: 60 }, (_, i) => ({ time: `05:00:${String(i).padStart(2, "0")}`, kind: "SIP", text: `line ${i} ${"x".repeat(900)}` }));
  const r = drawn(pbxLogReport(D, { lines, notes: ["The log level is too low for tls."] }));
  assert.equal(r.rows[0].label, "Note"); assert.match(r.rows[1].note, /^line 59/); assert.equal(r.rows.at(-1).label, "35 older lines");
  assert.equal(drawn(pbxLogReport(null, { lines: [], notes: ["No line matched."] })).outcome, "unchecked");
});

test("certificates: failing names come first, and an upload gets a clear yes or no", () => {
  const check = (host, status, problems = []) => ({ host, status, problems, warnings: [], cert: { validTo: "2027-03-01T00:00:00Z", daysLeft: 63 } });
  const r = drawn(certificatesReport(null, { summary: "2 names checked.", notes: ["ACME is off."], leftovers: [{}], checks: [check("a.example.com", "ok"), check("b.example.com", "fail", ["it is expired"])] }));
  assert.equal(r.outcome, "failed"); assert.equal(r.rows[0].label, "b.example.com"); assert.match(r.rows[1].note, /valid until 2027-03-01 \(63 days\)/); assert.match(JSON.stringify(r.rows), /1 certificate from tenants/);
  assert.match(drawn(certificateUploadReport(D, { status: "fail", problems: ["the private key has a password"], warnings: [], certificate: null })).headline, /Do not import/);
  const lines = drawn(certificateUploadReport(D, { status: "fail", problems: ["x"], warnings: [], certificate: null, checks: [{ label: "Dates", status: "ok", note: "fine" }, { label: "Intermediate certificate", status: "fail", note: "missing" }] })).rows;
  assert.equal(lines[0].label, "Intermediate certificate"); assert.equal(lines[0].status, "bad"); assert.equal(lines[1].status, "ok");
});

test("alerts: a failed delivery and a stopped watch are red", () => {
  const item = (outcome) => ({ at, test: false, channel: "phone", outcome, devices: 1, sent: outcome === "sent" ? 1 : 0, phones: [], reason: null, event: { type: "trouble", id: "x", title: "Phone lost registration: extension 2039", domain: D } });
  const chain = { watch: { watching: true, lastCheck: at, lastError: null } }, read = (rows) => alerts(rows, { now });
  assert.equal(drawn(alertsReport(D, { alerts: read([item("sent")]), chain, notes: [] })).outcome, "done");
  assert.equal(drawn(alertsReport(D, { alerts: read([item("failed")]), chain, notes: [] })).outcome, "failed");
  assert.equal(drawn(alertsReport(D, { alerts: read([]), chain: { watch: { watching: false } }, notes: [] })).outcome, "failed");
  assert.equal(drawn(alertsReport(D, { alerts: read([]), chain: {}, notes: [] })).outcome, "unchecked");
});

test("change history never says applied when it was not", () => {
  const base = { changeId: "c1", found: true, approval: null, applied: null, events: [{ at, step: "change_planned" }] };
  assert.match(drawn(changeHistoryReport({ ...base, approval: { asked: true, waiting: true } })).headline, /Waiting/);
  assert.match(drawn(changeHistoryReport({ ...base, approval: { asked: true, denied: true } })).headline, /Denied/);
  assert.equal(drawn(changeHistoryReport(base)).outcome, "unchecked");
  const done = drawn(changeHistoryReport({ ...base, approval: { asked: true, approvedBy: "ham" }, applied: { at } }));
  assert.equal(done.outcome, "done"); assert.match(JSON.stringify(done.rows), /Approved by.*ham/);
  assert.equal(drawn(changeHistoryReport({ changeId: "x", found: false })).outcome, "unchecked");
});

test("voice agent: the way to OpenAI, warnings and what it is set up to do", () => {
  const good = { status: "ok", problems: [], trunk: { name: "OpenAI" }, dialPlan: { name: "Default" }, summary: "Ready" };
  const bad = { status: "problem", problems: [{ code: "no-trunk", text: "There is no OpenAI trunk on this tenant.", fixLabel: "Add the OpenAI trunk" }], trunk: null, summary: "x" };
  assert.equal(drawn(routeReport(D, "800", good)).outcome, "done"); assert.equal(drawn(routeReport(D, null, bad)).rows[0].label, "Add the OpenAI trunk");
  assert.equal(drawn(routeReport(D, null, { status: "unknown", problems: [], summary: "The trunks could not be read." })).outcome, "unchecked");
  const data = { hasScript: true, madeByBuilder: true, ai: { provider: "openai", model: "gpt-realtime-2.1", greeting: "Hello", transfers: [{ name: "Front desk", number: "2005" }], fallback: "2001", fallbackSeconds: 10 }, openaiRoute: good };
  const r = drawn(voiceAgentReport(D, "800", data)); assert.equal(r.outcome, "done"); assert.match(JSON.stringify(r.rows), /Front desk: 2005/); assert.match(JSON.stringify(r.rows), /Goes to 2001 after 10 seconds/);
  assert.equal(drawn(voiceAgentReport(D, "800", { ...data, openaiRoute: bad })).outcome, "failed");
  assert.equal(drawn(voiceAgentReport(D, "800", { hasScript: false })).outcome, "unchecked");
});

test("find an extension: who it is on each tenant, without the email address", () => {
  const r = drawn(findExtensionReport("2039", { matches: [{ domain: D, records: [{ name: "2039", first_name: "Sofia", display_name: "Webb", email_address: "sofia@example.com", regs: 1, dnd: false }] }], errors: [] }, 12));
  assert.match(r.headline, /found on 1 of 12 tenants/); assert.match(r.rows[0].note, /Sofia Webb . 1 phone registered/); assert.doesNotMatch(JSON.stringify(r), /example\.com"?,? ?sofia@|sofia@/);
  assert.equal(drawn(findExtensionReport("9", { matches: [], errors: [{ domain: D, error: "timeout" }] }, 2)).outcome, "unchecked");
});

test("buttons: each phone, then its buttons", () => {
  const phone = { address: "AABBCCDDEEFF", vendor: "Yealink", model: "T54W", registered: true, readable: true, keys: [{ name: "VPK", sort: 1, type: "extension", parameter: "2007", label: "Ann" }] };
  const r = drawn(buttonsReport(`2039@${D}`, [phone])); assert.equal(r.tenant, D); assert.equal(r.outcome, "done"); assert.deepEqual([r.rows[1].label, r.rows[1].note], ["VPK 1", 'Extension BLF 2007 "Ann"']);
  assert.equal(drawn(buttonsReport(`2039@${D}`, [{ ...phone, readable: false, error: "no answer", keys: [] }])).outcome, "failed");
});
