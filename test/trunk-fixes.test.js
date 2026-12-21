import test from "node:test";
import assert from "node:assert/strict";
import { settledState, compareWrite, readBackRowPicker } from "../admin.js";

test("a failing trunk's retry status does not cancel a plan", () => {
  const planned = settledState({ name: "Callcentric 2", reg_registrar: "bad.invalid", status: "408 Request Timeout", minor: "Registration failed, retry in 60 seconds", staadr: "" });
  const now = settledState({ name: "Callcentric 2", reg_registrar: "bad.invalid", status: "408 Request Timeout", minor: "Registration failed, retry in 45 seconds", staadr: "udp:1.2.3.4:5080" });
  assert.deepEqual(planned, now);
  assert.notDeepEqual(settledState({ reg_registrar: "a" }), settledState({ reg_registrar: "b" }), "a real setting change still cancels the plan");
});

test("live status is ignored in a trunk list too", () => {
  const a = settledState([{ id: "19", disabled: "false", status1: "200 OK", status2: "30 s" }]);
  const b = settledState([{ id: "19", disabled: "false", status1: "408 Request Timeout", status2: "retry in 60 seconds" }]);
  assert.deepEqual(a, b);
  assert.notDeepEqual(a, settledState([{ id: "19", disabled: "true", status1: "200 OK" }]));
});

test("turning a trunk off is checked against that trunk's 'disabled' field", () => {
  const list = [{ id: "1", disabled: "true" }, { id: "19", disabled: "true" }, { id: "25", disabled: "false" }];
  const off = compareWrite({ dis: "true" }, list, readBackRowPicker({ queryParams: { trunk: 19 } }));
  assert.deepEqual(off.applied, ["dis"]); assert.equal(off.allApplied, true);
  const on = compareWrite({ dis: "false" }, [{ id: "1", disabled: "true" }, { id: "19", disabled: "false" }], readBackRowPicker({ queryParams: { trunk: 19 } }));
  assert.equal(on.allApplied, true, "trunk 1 being off must not make trunk 19's check fail");
  const failed = compareWrite({ dis: "false" }, list, readBackRowPicker({ queryParams: { trunk: 19 } }));
  assert.deepEqual(failed.notApplied.map((row) => row.field), ["dis"]);
});

test("a 'back' event says it is back and how long it was down, not the old error as if it were current", async () => {
  const { settle } = await import("../watch-v1.js");
  const open = new Map();
  settle(open, [{ id: "trunk:t:19", kind: "trunk", domain: "t", title: "Trunk Callcentric 2 is down", detail: "Status: 408 Request Timeout" }], new Date("2026-12-21T06:15:00Z"));
  const [back] = settle(open, [], new Date("2026-12-21T06:18:00Z"));
  assert.equal(back.type, "recovered"); assert.equal(back.title, "Trunk Callcentric 2 is back");
  assert.match(back.detail, /^Back to normal after about 3 minutes\. While it was down: Status: 408 Request Timeout$/);
});
