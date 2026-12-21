import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { clean, ruleFor, describe, createWatchList, watchListView, resetWatchList, WatchListProblem, EMPTY } from "../watch-list-v1.js";
import { readTenant, compare, settle } from "../watch-v1.js";

const phone = (user, mac) => ({ user, username: mac, ua: "Yealink T58W", adr: "udp:1.2.3.4:5060" });
const MIN = 60000;

test("clean checks the list in plain words", () => {
  assert.deepEqual(clean(undefined), EMPTY);
  assert.deepEqual(clean({ phones: "listed", wait: "5", listed: [{ domain: "A.Example.com", extension: "2039", wait: 10 }, { domain: "a.example.com", extension: "2039" }] }),
    { phones: "listed", wait: 5, listed: [{ domain: "a.example.com", extension: "2039", wait: 10 }], ignored: [], sendTo: "phone", speed: "normal", quiet: null });
  assert.equal(clean({ sendTo: "both" }).sendTo, "both");
  assert.throws(() => clean({ sendTo: "fax" }), WatchListProblem);
  for (const bad of [{ phones: "some" }, { wait: -1 }, { wait: 1.5 }, { wait: 99999 }, { phones: "listed" }, { listed: "x" },
    { listed: [{ domain: "bad domain", extension: "1" }] }, { listed: [{ domain: "a.com", extension: "1 2" }] },
    { listed: [{ domain: "a.com", extension: "1" }], ignored: [{ domain: "a.com", extension: "1" }] }]) {
    assert.throws(() => clean(bad), WatchListProblem, JSON.stringify(bad));
  }
});

test("rules: ignored never alerts, listed mode skips the rest, an own wait beats the general wait", () => {
  const policy = clean({ phones: "listed", wait: 5, listed: [{ domain: "a.com", extension: "100" }, { domain: "*", extension: "200", wait: 30 }, { domain: "a.com", extension: "200", wait: 1 }], ignored: [{ domain: "a.com", extension: "300" }] });
  assert.deepEqual(ruleFor(policy, "a.com", "100"), { alert: true, waitMs: 5 * MIN, listed: true, why: "on the list" });
  assert.equal(ruleFor(policy, "b.com", "200").waitMs, 30 * MIN);   // * covers every tenant
  assert.equal(ruleFor(policy, "A.com", "200").waitMs, 1 * MIN);    // the exact tenant beats *
  assert.equal(ruleFor(policy, "a.com", "999").alert, false);       // not on the list
  assert.equal(ruleFor(policy, "a.com", "300").alert, false);       // never alert
  assert.equal(ruleFor(clean({ phones: "all", ignored: [{ domain: "*", extension: "7" }] }), "z.com", "7").alert, false);
  assert.equal(ruleFor(null, "a.com", "1").alert, true);
  assert.match(describe(policy), /Only the 3 phones on the list.*after 5 minutes\. 1 phone is never alerted/);
  assert.match(describe(EMPTY), /Every phone.*after about 2 minutes/);
});

test("the watch skips a never-alert phone, waits the set time, and still reports the others", () => {
  const policy = clean({ phones: "all", wait: 0, listed: [{ domain: "a.example", extension: "102", wait: 10 }], ignored: [{ domain: "a.example", extension: "101" }] });
  const rules = (domain, extension) => ruleFor(policy, domain, extension);
  const memory = new Map(), open = new Map();
  const all = [phone("101", "A"), phone("102", "B"), phone("103", "C")];
  let clock = 1_000_000;
  const look = (rows) => { const found = settle(open, compare(memory, "a.example", readTenant([], rows), rules, clock)); clock += MIN; return found; };
  look(all);                                                        // learns what is normal
  const gone = all.filter((row) => row.user === "103");             // 101 and 102 are gone, 103 stays
  assert.deepEqual(look(gone), []);                                 // first miss
  const second = look(gone);                                        // second miss: 101 is ignored, 102 must wait 10 minutes
  assert.deepEqual(second, []);
  for (let i = 0; i < 8; i++) assert.deepEqual(look(gone), []);     // still waiting: it was first missed 1 minute after the first look
  const late = look(gone);                                          // 102 has now been missing for 10 minutes
  assert.equal(late.length, 1); assert.match(late[0].title, /extension 102/);
  assert.equal(late.some((event) => /101/.test(event.title)), false);
  assert.equal(look(all)[0].type, "recovered");
});

test("saving keeps the list on disk, reads it back after a restart, and is logged", () => {
  const dir = mkdtempSync(join(tmpdir(), "watch-list-")), file = join(dir, "watch-list.json"), lines = [];
  const list = createWatchList({ file, audit: (event, details) => lines.push({ event, ...details }) });
  assert.equal(list.get().phones, "all");
  const saved = list.save({ phones: "listed", wait: 3, listed: [{ domain: "a.com", extension: "2039" }] }, "user:1");
  assert.match(saved.summary, /Only the 1 phone/);
  assert.equal(statSync(file).mode & 0o777, 0o600);
  assert.equal(JSON.parse(readFileSync(file, "utf8")).wait, 3);
  assert.equal(lines.at(-1).event, "watch_list_saved"); assert.equal(lines.at(-1).actor, "user:1"); assert.equal(lines.at(-1).before.phones, "all");
  assert.throws(() => list.save({ phones: "nope" }, "user:1"), WatchListProblem);
  assert.equal(list.get().phones, "listed");                        // a refused save changes nothing
  assert.equal(watchListView().listed.length, 1);                   // the AI tool sees the same list
  const again = createWatchList({ file });
  assert.equal(again.rule("a.com", "2039").waitMs, 3 * MIN); assert.equal(again.rule("a.com", "1").alert, false);
  writeFileSync(file, "{ not json");
  const broken = []; assert.equal(createWatchList({ file, audit: (event) => broken.push(event) }).get().phones, "all");
  assert.deepEqual(broken, ["watch_list_unreadable"]);
  resetWatchList();
  assert.match(watchListView().summary, /Every phone/);
});
