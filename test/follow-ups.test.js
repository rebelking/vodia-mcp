// Follow-up questions: settings that need a partner are reported, never blocked.
import test from "node:test";
import assert from "node:assert/strict";
import { accountKind, followUpQuestions, followUpText } from "../follow-ups.js";

const HUNT = { alias: ["600"], algo: "", st1_ext: "", st1_dur: "", st2_ext: "", st2_dur: "", st3_ext: "", st3_dur: "", st4_ext: "" };
const fields = (qs) => qs.map((q) => q.field);

test("the kind of account comes from its settings or its type", () => {
  assert.equal(accountKind(HUNT), "huntgroup");
  assert.equal(accountKind({}, "hunts"), "huntgroup");
  assert.equal(accountKind({ wait_time: "" }), "queue");
  assert.equal(accountKind({}, "acds"), "queue");
  assert.equal(accountKind({ first_name: "" }), null);
});

test("hunt group extensions with no ring time ask for it, then the next steps and a final stage", () => {
  const qs = followUpQuestions({ current: HUNT, changes: { st1_ext: "101 102 103" } });
  assert.deepEqual(fields(qs), ["st1_dur", "algo", "st2_ext", "st4_ext"]);
  assert.match(qs[0].question, /101 102 103.*How many seconds/);
});

test("a ring time given with the extensions is not asked again", () => {
  const qs = followUpQuestions({ current: HUNT, changes: { st1_ext: "101 102", st1_dur: "30", algo: "parallel" } });
  assert.deepEqual(fields(qs), ["st2_ext", "st4_ext"]);
});

test("a ring time already on the PBX counts", () => {
  const qs = followUpQuestions({ current: { ...HUNT, st1_ext: "101", st1_dur: "20", algo: "x" }, changes: { st2_ext: "102" } });
  assert.deepEqual(fields(qs), ["st2_dur", "st3_ext", "st4_ext"]);
});

test("a fully set up hunt group has nothing open", () => {
  const qs = followUpQuestions({ current: HUNT, changes: { algo: "x", st1_ext: "101", st1_dur: "20", st2_ext: "102", st2_dur: "20", st3_ext: "103", st3_dur: "20", st4_ext: "8101" } });
  assert.deepEqual(qs, []);
});

test("a hunt group change that does not touch the steps asks nothing", () => {
  assert.deepEqual(followUpQuestions({ current: HUNT, changes: { display: "Bakery" } }), []);
});

test("a new hunt group made in the same batch is covered by its type", () => {
  const qs = followUpQuestions({ current: {}, changes: { st1_ext: "101" }, type: "hunts" });
  assert.deepEqual(fields(qs), ["st1_dur", "algo", "st2_ext", "st4_ext"]);
});

test("queues ask for the missing half of the wait limit and the full-queue destination", () => {
  const queue = { wait_time: "", wait_dest: "", maxcall: "", max_call_dest: "" };
  assert.deepEqual(fields(followUpQuestions({ current: queue, changes: { wait_time: "120" } })), ["wait_dest"]);
  assert.deepEqual(fields(followUpQuestions({ current: queue, changes: { wait_dest: "700" } })), ["wait_time"]);
  assert.deepEqual(fields(followUpQuestions({ current: queue, changes: { maxcall: "10" } })), ["max_call_dest"]);
  assert.deepEqual(followUpQuestions({ current: queue, changes: { wait_time: "120", wait_dest: "700" } }), []);
});

test("extensions are left alone", () => {
  assert.deepEqual(followUpQuestions({ current: { first_name: "" }, changes: { first_name: "Sam" } }), []);
});

test("the text tells the assistant to ask, after the change", () => {
  assert.equal(followUpText([]), "");
  const text = followUpText(followUpQuestions({ current: HUNT, changes: { st1_ext: "101" } }), "600");
  assert.match(text, /STILL OPEN for 600/);
  assert.match(text, /How many seconds/);
});
