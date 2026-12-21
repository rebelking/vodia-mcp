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

test("the progress bar follows the installer's step lines", async () => {
  const { updateProgress } = await import("../updates-v1.js");
  assert.equal(updateProgress("", { waiting: true }).step, 0);
  assert.deepEqual(updateProgress(""), { step: 0, total: 6, label: "Starting", percent: 5 });
  const log = "Vodia MCP update\n\n[1/6] Check the web address and ports\n  OK  fine\n\n[3/6] Get Vodia MCP\n  OK  got it";
  assert.deepEqual(updateProgress(log), { step: 3, total: 6, label: "Get Vodia MCP", percent: 42 });
  assert.equal(updateProgress("[6/6] Set up HTTPS").percent, 92);
  assert.ok(updateProgress("[9/6] odd").percent <= 95, "never shows done before the install says so");
});

test("status carries progress only while an install runs", async () => {
  const { dir, updates } = setup();
  writeFileSync(join(dir, "update.log"), "[2/6] Install Node.js and Caddy\n");
  writeFileSync(join(dir, "update-status.json"), JSON.stringify({ state: "running", ref: "main" }));
  assert.equal(updates.status().progress.label, "Install Node.js and Caddy");
  writeFileSync(join(dir, "update-status.json"), JSON.stringify({ state: "done", ref: "main", message: "Installed main" }));
  assert.equal(updates.status().progress, null);
});
