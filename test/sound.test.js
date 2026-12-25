// Where bad sound comes from: the phone, the customer's network, the PBX or the carrier, and when not to say.
import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { compareSound, customerNote, readSound, siteOf, soundLegs, soundOfTenant } from "../sound-v1.js";
import { checkPhone, checkTenant } from "../find-problem-v1.js";
import { createQualityLog, trends } from "../trends-v1.js";
import { callRecord, callRow } from "./call-record-helper.js";

const A = "198.51.100.21", B = "203.0.113.9", GOOD = { mos: 4.2, loss: "0.0" }, POOR = { mos: 2.8, loss: "7.0" };
// Each entry is one call: [caller, callee, caller's side, callee's side].
const callsOf = (list) => list.map(([from, to, a, b], i) => callRecord({ id: 100 + i, start: 1798000000 + i * 600, from: ["", from], to: ["", to], sides: [a, b] }));
const legsOf = (list) => callsOf(list).flatMap((record) => soundLegs(record));
const times = (n, call) => Array.from({ length: n }, () => call);
const at = (ip, sound = GOOD) => ({ ip, ...sound });

test("one bad phone among good ones at the same location is the phone", () => {
  const found = compareSound({ phone: "204", legs: legsOf([...times(6, ["204", "201", at(A, POOR), at(A)]), ...times(4, ["202", "203", at(A), at(A)])]) });
  assert.equal(found.where, "phone"); assert.equal(found.sure, "high");
  assert.deepEqual([found.groups.phone.bad, found.groups.site.bad, found.groups.site.phones], [6, 0, 3]);
  assert.match(found.steps.join(" "), /cable and socket/); assert.match(found.steps.at(-1), /PCAP/);
  assert.match(customerNote({ domain: "one.example.com", result: found }), /6 of 6 calls sounded bad[\s\S]*What to do next/);
});
test("every phone at one location bad, elsewhere fine, is that customer's network", () => {
  const found = compareSound({ phone: "204", legs: legsOf([...times(5, ["204", "201", at(A, POOR), at(A, POOR)]), ...times(5, ["301", "302", at(B), at(B)])]) });
  assert.equal(found.where, "customer network"); assert.equal(found.sure, "high"); assert.match(found.steps.join(" "), /router/);
});
test("phones at several locations bad points at the PBX", () => {
  assert.equal(compareSound({ phone: "204", legs: legsOf(times(5, ["204", "301", at(A, POOR), at(B, POOR)])) }).where, "pbx");
});
test("only the carrier's side bad is the carrier", () => {
  const records = callsOf(times(6, ["204", "0", at(A), at(B, POOR)]));
  for (const record of records) { record.trunklegs = [{ ...record.extensionlegs.pop(), extension: undefined, trunk: "Main line" }]; }
  const legs = records.flatMap((record) => soundLegs(record));
  const found = compareSound({ phone: "204", legs });
  assert.equal(found.where, "carrier"); assert.match(found.because.join(" "), /Main line/); assert.equal(soundOfTenant(legs).where, "carrier");
});
test("it does not name a place on too little", () => {
  assert.equal(compareSound({ phone: "204", legs: legsOf([["204", "201", at(A, POOR), at(A)]]) }).where, "unknown");
  assert.equal(compareSound({ phone: "204", legs: legsOf([["204", "201", at(A, POOR), at(A)], ...times(9, ["204", "201", at(A), at(A)])]) }).where, "unknown");
  assert.equal(compareSound({ phone: "999", legs: legsOf(times(4, ["204", "201", at(A), at(A)])) }).where, "unknown");
  // A phone alone at its location: the phone and its network can't be told apart, and it says so.
  const alone = compareSound({ phone: "204", legs: legsOf(times(5, ["204", "301", at(A, POOR), at(B)])) });
  assert.equal(alone.where, "customer network"); assert.notEqual(alone.sure, "high"); assert.match(alone.headline, /itself, its network or the internet/);
});
test("a phone whose sound never arrives counts as bad, and a missing count does not", () => {
  const [mine] = soundLegs(callRecord({ from: ["", "204"], sides: [{ packets: 0 }] }));
  assert.equal(mine.silent, true); assert.match(mine.why[0], /no sound/);
  const record = callRecord(); record.extensionlegs[0].quality = record.extensionlegs[0].quality.replace(/PACKETS=\d+/, "");
  assert.equal(soundLegs(record)[0].silent, false);
});
test("a location is a public address, or an address block inside a private network", () => {
  assert.equal(siteOf("udp:198.51.100.21:5060"), "198.51.100.21"); assert.equal(siteOf("tls:192.168.1.20:5061"), "192.168.1.x"); assert.equal(siteOf("tls:[2001:db8::1]:5061"), "2001:db8::1"); assert.equal(siteOf(""), "");
});
const pbx = (records, extra = {}) => async (operation, { pathParams, queryParams } = {}) => {
  if (operation in extra) return extra[operation](pathParams);
  if (operation.endsWith("cdrs_1")) return records.map(callRow);
  if (operation.endsWith("_cdr")) return records.find((record) => String(record.id) === String(queryParams.id));
  return [];
};
test("the phone check and the tenant check agree, and the tenant check finds the phone by itself", async () => {
  const records = callsOf([...times(6, ["204", "201", at(A, POOR), at(A)]), ...times(4, ["202", "203", at(A), at(A)])]), read = pbx(records);
  const tenant = await checkTenant({ domain: "one.example.com", read }), phone = await checkPhone({ domain: "one.example.com", extension: "204", symptom: "bad_quality", read });
  assert.equal(tenant.phones[0].name, "204"); assert.equal(tenant.where, "phone"); assert.equal(phone.verdict, "phone"); assert.equal(phone.sound.headline, tenant.headline); assert.ok(phone.customerNote);
});
test("no record could be read: an error, not a clean bill of health", async () => {
  await assert.rejects(readSound({ domain: "one.example.com", read: pbx(callsOf([["204", "201", at(A), at(A)]]), { get_rest_domain_domain_cdr: () => { throw new Error("no"); } }) }), /did not give/);
});
test("Trends for one tenant counts only that tenant, and lists the worst tenant first", () => {
  const quality = createQualityLog(new DatabaseSync(":memory:")), now = Date.parse("2026-12-25T12:00:00Z"), call = (mos, bad) => ({ at: "2026-12-25T10:00:00Z", bad, legs: [{ mos }] });
  quality.add("a.example.com", [call(4.2, false), call(4.4, false)], now); quality.add("b.example.com", [call(2.5, true)], now);
  const changes = [{ at: now - 1000, domain: "a.example.com" }, { at: now - 1000, domain: "" }];
  const all = trends({ quality, changes, now }), one = trends({ quality, changes, domain: "a.example.com", now });
  assert.deepEqual([all.quality.calls, all.totals.today, all.tenants[0].domain], [3, 2, "b.example.com"]);
  assert.deepEqual([one.quality.calls, one.quality.mos, one.totals.today], [2, 4.3, 1]);
});
