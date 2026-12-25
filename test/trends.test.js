// Trends: days follow the time zone, weeks start on Monday, months never repeat, and call scores add up per hour.
import test from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { createChangeReader, createQualityLog, lastDay, trends } from "../trends-v1.js";

const now = Date.parse("2026-03-31T02:30:00Z"), change = (at, more = {}) => ({ at: Date.parse(at), id: "", failed: false, ...more });
const call = (mos, bad = false, at = null) => ({ at, bad, legs: [{ mos: 4.4 }, { mos }] });

test("a late evening change belongs to that evening, not to the server's next day", () => {
  const quality = createQualityLog(new DatabaseSync(":memory:")), changes = [change("2026-03-31T01:00:00Z"), change("2026-03-30T12:00:00Z"), change("2026-03-29T12:00:00Z")];
  const here = trends({ by: "day", zone: "America/New_York", changes, quality, now });
  assert.deepEqual(here.rows.slice(-2).map((row) => [row.start, row.changes]), [["2026-03-29", 1], ["2026-03-30", 2]]);
  assert.equal(trends({ by: "day", zone: "UTC", changes, quality, now }).rows.at(-1).changes, 1);
  // March 30 is a Monday, so the 29th is in the week before.
  assert.deepEqual(trends({ by: "week", zone: "America/New_York", changes, quality, now }).rows.slice(-2).map((row) => [row.start, row.changes]), [["2026-03-23", 1], ["2026-03-30", 2]]);
  const months = trends({ by: "month", zone: "UTC", changes, quality, now }).rows.map((row) => row.start);
  assert.equal(new Set(months).size, 12); assert.equal(months[0], "2025-04-01"); assert.equal(months.at(-1), "2026-03-01");
});

test("call scores: the worst side counts, calls without a score are left out", () => {
  const quality = createQualityLog(new DatabaseSync(":memory:"));
  quality.add("one.example.com", [call(4), call(3, true), { at: null, bad: false, legs: [] }, call(0)], now);
  quality.add("two.example.com", [call(4.1, false, "2026-03-30T10:00:00Z")], now);
  // The last call(0) has one good side, 4.4: a zero means the phone sent no score.
  assert.deepEqual(lastDay(quality, now), { calls: 4, bad: 1, mos: 3.88 });
  const rows = trends({ by: "day", zone: "UTC", changes: [], quality, now }).rows;
  assert.deepEqual(rows.slice(-3).map((row) => [row.mos, row.calls]), [[null, 0], [4.1, 1], [3.8, 3]]);
});

test("the log is read on from where it was, also past a half-written line and after it starts again", async () => {
  const dir = mkdtempSync(join(tmpdir(), "vodia-trends-")), file = join(dir, "audit.jsonl"), read = createChangeReader(file);
  const line = (id) => JSON.stringify({ timestamp: "2026-03-30T12:00:00Z", tool: "vodia_change_applied", details: { change_id: id, note: "\u00e9" } });
  try {
    assert.equal((await read()).length, 0);
    writeFileSync(file, line("a") + "\n" + line("b").slice(0, 30)); assert.equal((await read()).length, 1);
    appendFileSync(file, line("b").slice(30) + "\n"); assert.deepEqual((await Promise.all([read(), read()])).map((list) => list.length), [2, 2]);
    writeFileSync(file, line("c") + "\n"); assert.deepEqual((await read()).map((item) => item.id), ["c"]);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
