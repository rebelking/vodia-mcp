import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createUpdates, SAFE_REF } from "../updates-v1.js";

const github = (names) => async () => ({ ok: true, status: 200, json: async () => names.map((name) => ({ name, commit: { sha: "abcdef1234" } })) });
const setup = (names = ["redact-hardening", "main", "x;rm -rf /"]) => {
  const dir = mkdtempSync(join(tmpdir(), "upd-")), helper = join(dir, "helper.path");
  writeFileSync(helper, "");
  return { dir, helper, updates: createUpdates({ dataDir: dir, fetchImpl: github(names), helperPath: helper, logPath: join(dir, "update.log") }) };
};

test("branches come from GitHub with main first, and unsafe names are dropped", async () => {
  const { updates } = setup();
  assert.deepEqual((await updates.branches()).map((b) => b.name), ["main", "redact-hardening"]);
});

test("asking for a branch leaves a request file for the helper", async () => {
  const { dir, updates } = setup();
  await updates.request("redact-hardening", "hc@vodia.com");
  const saved = JSON.parse(readFileSync(join(dir, "update-request.json"), "utf8"));
  assert.equal(saved.ref, "redact-hardening");
  assert.equal(updates.status().pending.ref, "redact-hardening");
  await assert.rejects(updates.request("main", "hc@vodia.com"), /already running/);
});

test("unknown, unsafe or helper-less requests are refused and leave nothing behind", async () => {
  const { dir, helper, updates } = setup();
  await assert.rejects(updates.request("nope", "a"), /no branch/);
  await assert.rejects(updates.request("main; reboot", "a"), /not a branch/);
  await assert.rejects(updates.request("-x", "a"), /not a branch/);
  const other = createUpdates({ dataDir: dir, fetchImpl: github(["main"]), helperPath: helper + ".missing" });
  await assert.rejects(other.request("main", "a"), /not set up/);
  assert.equal(existsSync(join(dir, "update-request.json")), false);
  assert.equal(SAFE_REF.test("feature/new-thing"), true);
});
