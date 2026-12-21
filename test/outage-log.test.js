import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createOutageLog, fromAudit, minutesText, nameOf, outageHistory, resetOutageLog } from "../outage-log-v1.js";
import { compare, readTenant, settle } from "../watch-v1.js";

const T = Date.parse("2026-12-21T17:00:00.000Z"), at = (min) => new Date(T + min * 60000).toISOString();
const down = (ext, min) => ({ type: "trouble", at: at(min), since: at(min), id: `phone:a.com:${ext}|M`, kind: "phone", domain: "a.com", title: `Phone lost registration: extension ${ext} (Yealink)`, detail: "gone", account: ext });
const back = (ext, min) => ({ ...down(ext, min), type: "recovered", title: `Phone registered again: extension ${ext} (Yealink)` });
const fresh = () => join(mkdtempSync(join(tmpdir(), "outages-")), "outages.json");

test("outages are summed up with their length, and what is still down", () => {
  let clock = T + 200 * 60000;
  const file = fresh(), log = createOutageLog({ file, now: () => clock });
  assert.equal(log.view().summary, "Nothing went down in the last 24 hours.");
  log.add(down("2022", 0)); log.add(back("2022", 143));
  log.add({ ...down("x", 150), id: "trunk:b.com:1", kind: "trunk", domain: "b.com", title: "Trunk Callcentric is down" });
  const view = log.view();
  assert.equal(view.summary, "In the last 24 hours: 1 phone outage, 1 trunk outage. 1 still open now. Longest: extension 2022 (Yealink), 2 h 23 min.");
  assert.deepEqual(view.items.map((i) => [i.name, i.how, i.minutes]), [["Callcentric", "open", 50], ["extension 2022 (Yealink)", "back", 143]]);
  assert.equal(log.view({ domain: "A.com" }).items.length, 1);
  assert.equal(statSync(file).mode & 0o777, 0o600);
  assert.equal(outageHistory().items.length, 2); resetOutageLog(); assert.equal(outageHistory().items.length, 0);
  clock += 3 * 86_400_000;
  assert.deepEqual(log.view().items.map((i) => i.kind), ["trunk"]);        // still down, so still shown
  assert.equal(log.view({ days: 7 }).items.length, 2);
  clock += 100 * 86_400_000; log.add(down("9", 1)); assert.ok(!readFileSync(file, "utf8").includes("2022"));
});

test("history survives a restart; an open outage goes on if it is seen down again, else its end is unknown", () => {
  const file = fresh(), now = () => T + 60 * 60000;
  const first = createOutageLog({ file, now }); first.add(down("1", 0)); first.add(down("2", 0));
  const second = createOutageLog({ file, now });
  assert.deepEqual(second.view().items.map((i) => [i.how, i.minutes]), [["unknown", null], ["unknown", null]]);
  second.add(down("1", 30));
  assert.equal(second.view().items.length, 2);
  assert.deepEqual(second.view().items.find((i) => i.account === "1").minutes, 60);
  second.add(back("1", 45)); assert.equal(second.view().items.find((i) => i.account === "1").minutes, 45);
  writeFileSync(file, "{ nope"); assert.equal(createOutageLog({ file, now }).view().items.length, 0);
  resetOutageLog();
});

test("the first start reads earlier alerts from the audit log", () => {
  const line = (tool, min, title) => JSON.stringify({ timestamp: at(min), mode: "read", tool, details: { domain: "a.com", title } });
  const text = [line("pbx_trouble", 0, "Phone lost registration: extension 2007 (Yealink SIP-T58W)"), "junk", line("list_trunks", 1, "x"), line("pbx_recovered", 141, "Phone registered again: extension 2007 (Yealink SIP-T58W)")].join("\n");
  const [record] = fromAudit(text);
  assert.equal(record.how, "back"); assert.equal(record.account, "2007"); assert.equal(record.kind, "phone");
  const file = fresh(), auditFile = file + ".audit"; writeFileSync(auditFile, text);
  assert.equal(createOutageLog({ file, auditFile, now: () => T + 200 * 60000 }).view().items[0].minutes, 141);
  resetOutageLog();
  assert.equal(nameOf("Trunk T1 is back"), "T1"); assert.equal(nameOf("4 phones: registrations are back"), "4 phones");
  assert.equal(minutesText(1500), "1 d 1 h"); assert.equal(minutesText(120), "2 h");
});

test("a phone that joins a bigger outage gets no false all-clear", () => {
  const memory = new Map(), open = new Map();
  const all = ["1", "2", "3", "4"].map((user) => ({ user, username: user, ua: "Yealink", adr: "x" }));
  const look = (rows) => settle(open, compare(memory, "a.com", readTenant([], rows)));
  look(all); look(all.slice(1));
  assert.equal(look(all.slice(1))[0].type, "trouble");
  look(all.slice(3));
  assert.deepEqual(look(all.slice(3)).map((e) => [e.type, e.kind]), [["trouble", "phones"], ["joined", "phone"]]);
});
