import test from "node:test";
import assert from "node:assert/strict";
import { clean, describe, isQuiet, WatchListProblem } from "../watch-list-v1.js";
import { compare, holdNew, needsSecondLook, readTenant, resetPbxWatch, startPbxWatch, troubleNow } from "../watch-v1.js";

const phone = (user) => ({ user, username: user, ua: "Yealink", adr: "x" });
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
function pbx() {
  const box = { phones: ["1", "2"].map(phone), trunk: "200 OK", fail: false, events: [], fast: true, quiet: false };
  box.watch = startPbxWatch({
    domains: async () => ["a.com"], recheckMs: 20, fast: () => box.fast, quiet: () => box.quiet, onEvent: (e) => box.events.push(`${e.type} ${e.account}`),
    readPbx: async (op) => { if (box.fail) throw new Error("no answer"); return /trunks/.test(op) ? [{ id: "1", name: "T", type: "register", status1: box.trunk }] : /registrations/.test(op) ? box.phones : []; },
  });
  return box;
}

test("speed and quiet time are checked, and quiet time can cross midnight in its own time zone", () => {
  const list = clean({ speed: "fast", quiet: { from: "23:55", to: "00:10", zone: "America/New_York" } });
  assert.match(describe(list), /10 to 40 seconds.*Quiet every day from 23:55 to 00:10/);
  const at = (iso) => isQuiet(list, Date.parse(iso));
  assert.equal(at("2026-12-21T04:54:59Z"), false); assert.equal(at("2026-12-21T04:55:00Z"), true);
  assert.equal(at("2026-12-21T05:01:00Z"), true); assert.equal(at("2026-12-21T05:10:00Z"), false);
  assert.equal(at("2026-07-21T04:01:00Z"), true);                    // summer time moves with the clock on the wall
  assert.equal(isQuiet(clean({})), false);
  for (const bad of [{ speed: "warp" }, { quiet: { from: "9", to: "10:00" } }, { quiet: { from: "10:00", to: "10:00" } }, { quiet: { from: "10:00", to: "11:00", zone: "Mars/Base" } }]) assert.throws(() => clean(bad), WatchListProblem);
});

test("fast: one missed look is followed by a second one within seconds; normal waits for the next full look", async () => {
  const box = pbx();
  await box.watch.checkNow();
  box.phones = [phone("2")]; box.trunk = "408";
  await box.watch.checkNow(); assert.deepEqual(box.events, []);
  await sleep(60); assert.deepEqual(box.events, ["trouble 1"]);      // the phone, not yet the trunk
  await box.watch.checkNow(); assert.deepEqual(box.events, ["trouble 1", "trouble T"]);
  box.phones = ["1", "2"].map(phone); box.trunk = "200 OK"; await box.watch.checkNow();
  assert.deepEqual(box.events.slice(2).sort(), ["recovered 1", "recovered T"]);
  box.fast = false; box.events.length = 0; box.phones = [phone("2")];
  await box.watch.checkNow(); await sleep(60); assert.deepEqual(box.events, []);
  box.watch.stop(); resetPbxWatch();
});

test("a phone that is back at the second look raises nothing", async () => {
  const box = pbx();
  await box.watch.checkNow(); box.phones = [phone("2")]; await box.watch.checkNow();
  box.phones = ["1", "2"].map(phone); await sleep(60); await box.watch.checkNow();
  assert.deepEqual(box.events, []); box.watch.stop(); resetPbxWatch();
});

test("quiet time holds new alerts and reports what is still down when it ends; an open problem stays open", async () => {
  const box = pbx();
  await box.watch.checkNow(); box.quiet = true; box.phones = [phone("2")]; box.trunk = "408";
  for (let i = 0; i < 3; i++) await box.watch.checkNow();
  assert.deepEqual(box.events, []);
  box.trunk = "200 OK"; box.quiet = false; await box.watch.checkNow();
  assert.deepEqual(box.events, ["trouble 1"]);
  box.quiet = true; await box.watch.checkNow(); assert.equal(troubleNow().open.length, 1);
  box.watch.stop(); resetPbxWatch();
  const one = { id: "phone:a:1", kind: "phone", domain: "a" }, group = { id: "phones:a", kind: "phones", domain: "a" };
  assert.deepEqual(holdNew(new Map([[one.id, one]]), [group]), [one]);
});

test("a PBX that does not answer is not a recovery", async () => {
  const box = pbx();
  await box.watch.checkNow(); box.phones = [phone("2")]; await box.watch.checkNow(); await box.watch.checkNow();
  box.fail = true; await box.watch.checkNow(); await sleep(60);
  assert.deepEqual(box.events, ["trouble 1"]); assert.equal(troubleNow().open.length, 1);
  box.watch.stop(); resetPbxWatch();
});

test("no second look for phones that never alert or have their own wait", () => {
  const memory = new Map(), look = (rows) => compare(memory, "a", readTenant([], rows));
  look([phone("1")]); look([]);
  assert.equal(needsSecondLook(memory, "a"), true);
  assert.equal(needsSecondLook(memory, "a", () => ({ alert: false, waitMs: 0 })), false);
  assert.equal(needsSecondLook(memory, "a", () => ({ alert: true, waitMs: 60000 })), false);
});
