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

// Attendant 700 as read from the PBX on 2026-12-20: row 0 is key 1 -> 101, row 1 key 2 -> 103, row 2 key 3 -> 700.
const ATT = { input_0: "1", code_0: "101", input_1: "2", code_1: "103", input_2: "3", code_2: "700", input_3: "", code_3: "", wavfile: "recordings/att4096.wav", timeout: "", operator: "" };

test("an attendant is recognised by its key table", () => {
  assert.equal(accountKind(ATT), "attendant");
  assert.equal(accountKind({}, "attendants"), "attendant");
});

test("a key with no destination, or a destination with no key, is asked about", () => {
  assert.deepEqual(fields(followUpQuestions({ current: ATT, changes: { input_3: "4" } })), ["code_3", "timeout", "operator"]);
  assert.deepEqual(fields(followUpQuestions({ current: ATT, changes: { code_3: "600" } })), ["input_3", "timeout", "operator"]);
  assert.match(followUpQuestions({ current: ATT, changes: { input_3: "4" } })[0].question, /Pressing 4 has no destination/);
});

test("a complete attendant asks nothing", () => {
  assert.deepEqual(followUpQuestions({ current: ATT, changes: { input_3: "4", code_3: "600", timeout: "600", operator: "101" } }), []);
});

test("a new attendant gets the whole questionnaire", () => {
  assert.deepEqual(fields(followUpQuestions({ current: {}, changes: { operator: "101" }, type: "attendants" })), ["input_0", "wavfile", "timeout"]);
});

test("an attendant change that does not touch keys, greeting, no-input or operator asks nothing", () => {
  assert.deepEqual(followUpQuestions({ current: ATT, changes: { display: "Bakery" } }), []);
});

test("a service flag's live clock does not count as a change made by someone else", async () => {
  const { settledState } = await import("../admin.js");
  const a = settledState({ mode: "manual", time: "2026 12 20 14:42:35 1" }), b = settledState({ mode: "manual", time: "2026 12 20 14:57:15 1" });
  assert.deepEqual(a, b);
  assert.deepEqual(settledState({ time: "10" }), { time: "10" }, "a time setting that is not the clock still counts");
});

test("receipts show on/off switches and policies, and still hide numbers, addresses and secrets", async () => {
  const { privacySafeAuditValue: show } = await import("../admin.js");
  assert.equal(show("ani_policy", "true"), "true", "a policy named ani_ is not a number");
  assert.equal(show("email_vmail", "true"), "true");
  assert.equal(show("cell_c2d", "false"), "false");
  assert.equal(show("ani", "6175550104"), "[REDACTED]");
  assert.equal(show("cell_always", "6175550111 6175550112"), "[REDACTED]", "a list of numbers is hidden");
  assert.equal(show("email_recadr", "maria@example.com"), "[REDACTED]");
  assert.equal(show("mb_pin", "4321"), "[REDACTED]");
  assert.equal(show("sip_hist", "abc"), "[REDACTED]");
  assert.equal(show("hunt", "600"), "600", "an extension number is shown");
});

test("two letters like es match a whole word, not letters inside Chinese or Japanese", async () => {
  const { pickChoice } = await import("../admin.js");
  const list = { title: "IVR language", empty: "System default", choices: [{ value: "en", label: "English" }, { value: "cn", label: "Chinese (simplified)" }, { value: "jp", label: "Japanese" }] };
  assert.match(pickChoice(list, "es").error, /does not exist here/);
  assert.equal(pickChoice(list, "jp").value, "jp");
  assert.equal(pickChoice(list, "eng").value, "en");
  assert.equal(pickChoice(list, "Japan").value, "jp");
});
