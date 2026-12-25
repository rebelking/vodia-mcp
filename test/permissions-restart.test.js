// Permissions follow their timer, not the server: an update or restart in between changes nothing.
import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { createApprovalDesk } from "../approvals.js";

const MINUTE = 60_000, real = Date.now;
const at = (ms, fn) => { Date.now = () => ms; try { return fn(); } finally { Date.now = real; } };
function server() {
  const db = new DatabaseSync(":memory:"), log = [];
  db.exec("CREATE TABLE users (id TEXT)");
  return { db, log, start: () => createApprovalDesk({ db, audit: (event, data) => log.push({ event, ...data }), publicBase: "https://x", seedPermissions: true }) };
}

test("working freely goes on after an update, with the same end time, and then ends by itself", () => {
  const s = server(), t0 = real();
  const { until } = at(t0, () => { const desk = s.start(); desk.setPermission("deletes", true, null, "me"); return desk.startFree(240, "me"); });
  for (const minutes of [1, 30, 239]) at(t0 + minutes * MINUTE, () => {
    const desk = s.start();
    assert.equal(desk.freeMode().on, true); assert.equal(desk.freeMode().until, until); assert.equal(until, t0 + 240 * MINUTE);
    assert.equal(desk.permission("sensitive").on, true); assert.equal(desk.mustAsk(["sensitive"], "apply_vodia_change"), false);
    assert.equal(desk.mustAsk(undefined, "aws_chime_apply_change"), true, "AWS always asks");
  });
  assert.equal(s.log.some((row) => row.event === "free_mode_ended"), false);
  at(t0 + 241 * MINUTE, () => {
    const desk = s.start();
    assert.equal(desk.freeMode().on, false); assert.equal(desk.permission("sensitive").on, false); assert.equal(desk.mustAsk([], "x"), true);
    assert.equal(desk.permission("deletes").on, true, "a switch the person turned on themself stays on");
    assert.equal(desk.mustAsk(["deletes"], "x"), true, "but it asks again");
  });
});

test("turning it off stays off after an update, and a damaged row never turns anything on", () => {
  const s = server(); let desk = s.start(); desk.startFree(60, "me"); desk.stopFree("me"); desk = s.start();
  assert.equal(desk.freeMode().on, false); assert.equal(desk.permission("system").on, false);
  desk.startFree(60, "me"); s.db.prepare("UPDATE mcp_settings SET value=? WHERE name='free'").run(JSON.stringify({ turnedOn: ["system"] }));
  desk = s.start(); assert.equal(desk.freeMode().on, false); assert.equal(desk.permission("system").on, false);
});

test("single switches and go ahead keep their timers through an update", () => {
  const s = server(), t0 = real();
  at(t0, () => { const desk = s.start(); desk.setPermission("sensitive", true, 60, "me"); desk.setPermission("system", true, null, "me"); desk.setNoAsk("changes", true, "me", 60); });
  at(t0 + 30 * MINUTE, () => { const desk = s.start(); assert.equal(desk.permission("sensitive").until, t0 + 60 * MINUTE); assert.equal(desk.noAsk("changes"), true); });
  at(t0 + 61 * MINUTE, () => { const desk = s.start(); assert.equal(desk.permission("sensitive").on, false); assert.equal(desk.noAsk("changes"), false); assert.equal(desk.permission("system").on, true); });
});
