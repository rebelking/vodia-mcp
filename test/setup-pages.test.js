// The grouped menu's addresses, what Home reads, and the AI permissions page's own two routes.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { proof, signInWithCode } from "./second-factor-helper.js";
import { callRecord, callRow } from "./call-record-helper.js";

const dir = mkdtempSync(join(tmpdir(), "vodia-pages-")), port = 38200 + (process.pid % 700), base = `http://127.0.0.1:${port}`;
const PASSWORD = "a long password", AUDIT = join(dir, "audit.jsonl");
const CALL = callRecord({ id: 7 });
let down = false, reads = 0, server, env, cookie, csrf;
const pbx = createServer((req, res) => {
  req.resume(); res.setHeader("content-type", "application/json");
  const path = new URL(req.url, "http://pbx").pathname;
  if (down) { res.statusCode = 503; return res.end("{}"); }
  if (path.endsWith("/system/status")) reads++;
  if (path.endsWith("one.example.com/cdrs")) return res.end(JSON.stringify([callRow(CALL)]));
  // The PBX looks a call up by its number, whatever tenant is in the address.
  if (path.endsWith("/cdr")) return res.end(JSON.stringify(new URL(req.url, "http://pbx").searchParams.get("id") === "7" ? CALL : []));
  res.end(JSON.stringify(path.endsWith("/domains") ? { 1: { name: "one.example.com" }, 2: { name: "two.example.com" } }
    : path.endsWith("/system/status") ? { version: "70.10 (Linux)", fsstat: "29%", current_calls: 5 }
    : path.endsWith("/status/registrations") ? { registrations: 21 } : path.endsWith("/status/total") ? { total: 30 }
    : path.endsWith("/domain_trunks") ? [{ id: 1, name: "Main", type: "register", status1: path.includes("two.") ? "408 Timeout" : "200 OK" }] : {}));
});
const web = async (path, body) => {
  const reply = await fetch(base + "/setup-api" + path, { method: body ? "POST" : "GET", headers: { "content-type": "application/json", origin: base, cookie: cookie || "", "x-setup-csrf": csrf || "" }, ...(body ? { body: JSON.stringify(body) } : {}) });
  return { status: reply.status, cookie: reply.headers.get("set-cookie") || "", ...(await reply.json()) };
};
const sure = (path, body) => web(path, { ...body, proof: proof(PASSWORD) });
const levels = (answer) => Object.fromEntries([["changes", answer.changes], ["everyday", answer.noAskChanges ? "run" : "ask"], ...answer.permissions.map((item) => [item.name, !item.on ? "block" : item.noAsk ? "run" : "ask"])]);
const NORMAL = { changes: true, everyday: "ask", sensitive: "block", deletes: "block", bigdeletes: "block", system: "block" };

test.before(async () => {
  await new Promise((done) => pbx.listen(0, "127.0.0.1", done));
  writeFileSync(AUDIT, ["First", "Second", "Third", "Fourth"].map((title, i) => JSON.stringify({ timestamp: new Date(Date.now() - (9 - i) * 60000).toISOString(), tool: "change_applied_from_page", details: { title, change_id: `c${i}` } })).join("\n") + "\n");
  // The "operator" profile allows sensitive settings but no deletes, so both answers can be tested.
  env = { PATH: process.env.PATH, PUBLIC_BASE_URL: base, PORT: String(port), DB_PATH: join(dir, "auth.db"), SESSION_SECRET: "x".repeat(40), ADMIN_TOKEN: "admin-token", MCP_BEARER_TOKEN: "local-token", VODIA_ADMIN_PROFILE: "operator",
    VODIA_URL: `http://127.0.0.1:${pbx.address().port}`, VODIA_USER: "u", VODIA_PASS: "p", VODIA_PROVIDER_CONNECTION_STORE: join(dir, "p.enc"), VODIA_PROVIDER_CONNECTION_KEY_FILE: join(dir, "p.key"),
    VODIA_LEARNING_STORE: join(dir, "l.json"), VODIA_AUDIT_LOG: AUDIT, VODIA_MSP_AUTHZ_DB: join(dir, "m.db") };
  server = spawn(process.execPath, ["http.js"], { env, stdio: "ignore" });
  for (let i = 0; ; i++) { try { if ((await fetch(`${base}/health`)).ok) break; } catch {} if (i > 100) throw new Error("server did not start"); await new Promise((done) => setTimeout(done, 100)); }
  execFileSync(process.execPath, ["auth-cli.js", "create-admin", "--email", "owner@example.com", "--name", "Owner"], { env: { ...env, VODIA_BOOTSTRAP_PASSWORD: PASSWORD }, stdio: "ignore" });
});
test.after(async () => { pbx.close(); if (server.exitCode === null) { const gone = new Promise((done) => server.once("exit", done)); server.kill(); await gone; } rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); });

test("nothing on the new routes answers without signing in", async () => {
  assert.equal((await web("/overview")).status, 401);
  assert.equal((await web("/ai-mode", { mode: "ask" })).status, 401);
  assert.equal((await web("/permission-level", { name: "sensitive", level: "run" })).status, 401);
  const signedIn = await signInWithCode(web, { email: "owner@example.com", password: PASSWORD });
  cookie = signedIn.cookie.split(";")[0]; csrf = signedIn.csrf;
});

test("every page in the menu has its own address, with the same page rules as /setup", async () => {
  for (const path of ["/setup", "/setup/history", "/setup/trends", "/setup/calls", "/setup/permissions", "/setup/watch", "/approve", "/pcap"]) {
    const reply = await fetch(base + path), text = await reply.text();
    assert.equal(reply.status, 200, path); assert.match(text, /setup-assets\/app\.js/);
    assert.match(reply.headers.get("content-security-policy"), /default-src 'none'/, path);
  }
});

test("addresses used in notifications and older links still lead to a page", () => {
  const code = readFileSync(new URL("../setup/app.js", import.meta.url), "utf8");
  const pages = /const PAGES = \{([\s\S]*?)\n\};/.exec(code)[1], old = /const OLD_NAMES = \{(.*)\};/.exec(code)[1];
  for (const id of ["pbx", "apps", "changes", "history", "email", "watch", "people", "connections", "updates", "voice", "certificates", "phone", "feedback", "signin"]) assert.match(`${pages},${old}`, new RegExp(`\\b${id}:`), id);
});

test("when the PBX does not answer, Home says so instead of showing zeros, and tries again next time", async () => {
  down = true;
  const answer = await web("/overview");
  assert.equal(answer.status, 502); assert.match(answer.error, /did not answer/);
  down = false;
  assert.equal((await web("/overview")).phones, 42);
});

test("Home gets the PBX numbers, and keeps them for a moment instead of asking the PBX again", async () => {
  const before = reads, [one, two] = await Promise.all([web("/overview"), web("/overview")]);
  assert.equal(one.status, 200); assert.deepEqual([one.version, one.phones, one.trunksUp, one.trunksDown, one.calls, one.disk], ["70.10", 42, 1, 1, "5", "29%"]);
  assert.equal(one.attention.length, 1); assert.match(one.attention[0].text, /two\.example\.com/);
  assert.equal(two.at, one.at); assert.equal(reads, before);
});

test("Home's list of recent changes is short and newest first", async () => {
  const { items } = await web("/history?group=changes&limit=3");
  assert.deepEqual(items.map((item) => item.detail), ["Fourth", "Third", "Second"]);
  assert.equal((await web("/history?group=changes")).items.length, 4);
});

test("Ask me first needs proof coming from Look only, and puts every kind back to normal", async () => {
  assert.equal((await web("/ai-mode", { mode: "look" })).changes, false);
  assert.equal((await web("/ai-mode", { mode: "ask" })).status, 428);
  assert.equal((await web("/state")).changes, false);
  assert.deepEqual(levels(await sure("/ai-mode", { mode: "ask" })), NORMAL);
  assert.equal((await web("/ai-mode", { mode: "free" })).status, 422);
});

test("allowing more needs proof; allowing less does not", async () => {
  assert.equal((await web("/permission-level", { name: "sensitive", level: "ask" })).status, 428);
  assert.equal(levels(await sure("/permission-level", { name: "sensitive", level: "ask", minutes: 60 })).sensitive, "ask");
  assert.equal((await web("/permission-level", { name: "sensitive", level: "run" })).status, 428);
  const run = await sure("/permission-level", { name: "sensitive", level: "run", minutes: 240 });
  assert.equal(levels(run).sensitive, "run");
  assert.equal(levels(await web("/permission-level", { name: "sensitive", level: "ask" })).sensitive, "ask");
  assert.equal(levels(await web("/permission-level", { name: "sensitive", level: "block" })).sensitive, "block");
});

test("a time limit ends by itself, also for everyday changes", async () => {
  const answer = await sure("/permission-level", { name: "everyday", level: "run", minutes: 60 });
  const left = answer.noAskChangesUntil - Date.now();
  assert.ok(left > 59 * 60000 && left <= 60 * 60000);
  assert.equal(levels(await web("/permission-level", { name: "everyday", level: "ask" })).everyday, "ask");
});

test("sensitive settings can't promise to ask while everyday changes don't", async () => {
  await sure("/permission-level", { name: "sensitive", level: "ask" });
  assert.equal(levels(await sure("/permission-level", { name: "everyday", level: "run" })).sensitive, "run");
  assert.equal((await web("/permission-level", { name: "sensitive", level: "ask" })).status, 409);
  assert.deepEqual(levels(await web("/ai-mode", { mode: "ask" })), NORMAL);
});

test("levels the server settings don't allow, and wrong choices, are refused", async () => {
  const refused = await sure("/permission-level", { name: "deletes", level: "ask" });
  assert.equal(refused.status, 409); assert.match(refused.error, /VODIA_ADMIN_PROFILE=full/);
  for (const body of [{ name: "constructor", level: "ask" }, { name: "sensitive", level: "all" }, { name: "everyday", level: "block" }, { name: "sensitive", level: "ask", minutes: 7 }]) assert.equal((await sure("/permission-level", body)).status, 422, JSON.stringify(body));
  assert.deepEqual(levels(await web("/state")), NORMAL);
});

test("working freely blocks single levels; Look only ends it and it does not come back", async () => {
  await sure("/work-freely", { on: true, minutes: 60 });
  assert.equal((await web("/permission-level", { name: "sensitive", level: "block" })).status, 409);
  const look = await web("/ai-mode", { mode: "look" });
  assert.equal(look.freeMode.on, false); assert.equal(look.changes, false);
  assert.equal((await web("/permission-level", { name: "sensitive", level: "ask" })).status, 409);
  const ask = await sure("/ai-mode", { mode: "ask" });
  assert.equal(ask.freeMode.on, false); assert.deepEqual(levels(ask), NORMAL);
});

test("what was allowed before Look only does not come back after working freely", async () => {
  await sure("/permission-level", { name: "sensitive", level: "ask" });
  await web("/ai-mode", { mode: "look" });
  await sure("/work-freely", { on: true, minutes: 15 });
  assert.deepEqual(levels(await web("/work-freely", { on: false }).then(() => web("/state"))), NORMAL);
  // The same when changes were turned off another way, such as before this page had Look only.
  await sure("/permission-level", { name: "sensitive", level: "ask" });
  await web("/changes", { on: false });
  await sure("/work-freely", { on: true, minutes: 15 });
  await web("/work-freely", { on: false });
  assert.deepEqual(levels(await web("/state")), NORMAL);
});

test("Don't ask lasts as long as was picked, also when Ask me first had a shorter time", async () => {
  const hours = (answer) => { const { until } = answer.permissions.find((item) => item.name === "sensitive"); return until && Math.round((until - Date.now()) / 3_600_000); };
  await sure("/permission-level", { name: "sensitive", level: "ask", minutes: 60 });
  const longer = await sure("/permission-level", { name: "sensitive", level: "run", minutes: 240 });
  assert.equal(levels(longer).sensitive, "run"); assert.equal(hours(longer), 4);
  await web("/permission-level", { name: "sensitive", level: "ask" });
  assert.equal(hours(await sure("/permission-level", { name: "sensitive", level: "run", minutes: 60 })), 4);
  await web("/permission-level", { name: "sensitive", level: "ask" });
  assert.equal(hours(await sure("/permission-level", { name: "sensitive", level: "run" })), null);
  await web("/ai-mode", { mode: "ask" });
});

test("Home finds the last changes behind many lookups", async () => {
  const lookup = JSON.stringify({ timestamp: new Date().toISOString(), tool: "read_vodia_api", details: { operation_id: "x".repeat(1000) } }) + "\n";
  appendFileSync(AUDIT, lookup.repeat(3000));
  assert.deepEqual((await web("/history?group=changes&limit=3")).items.map((item) => item.detail), ["Fourth", "Third", "Second"]);
});

test("Trends counts each change once, on the day of the person who looks", async () => {
  assert.equal((await fetch(`${base}/setup-api/trends`)).status, 401);
  const before = await web("/trends?by=day&zone=UTC"), at = new Date().toISOString();
  assert.equal(before.rows.length, 30); assert.equal(before.quality.mos, null);
  const line = (tool, details) => JSON.stringify({ timestamp: at, tool, details }) + "\n";
  // The tool's own line for the same change is not a second change, and a failed one is counted apart.
  appendFileSync(AUDIT, line("account_batch_applied", { change_id: "t1" }) + line("change_applied_from_page", { change_id: "t1" }) + line("vodia_change_applied", { change_id: "t2" }) + line("change_applied_from_page", { change_id: "t3", failed: true }) + line("read_vodia_api", {}));
  const after = await web("/trends?by=day&zone=UTC");
  assert.equal(after.rows.at(-1).changes - before.rows.at(-1).changes, 2); assert.equal(after.rows.at(-1).failed - before.rows.at(-1).failed, 1);
  assert.equal(after.totals.today, after.rows.at(-1).changes);
  assert.equal((await web("/trends?by=week&zone=nowhere")).rows.length, 12);
});

test("one call opens by its number or its Call-ID, only for its own tenant and only for administrators", async () => {
  for (const path of ["calls?domain=one.example.com", "calls/one?domain=one.example.com&call=7"]) assert.equal((await fetch(`${base}/setup-api/${path}`)).status, 401);
  const list = await web("/calls?domain=one.example.com");
  assert.deepEqual(list.calls.map((call) => [call.id, call.answered, call.talked]), [["7", true, 125]]);
  for (const call of ["7", encodeURIComponent("call7@pbx")]) assert.equal((await web(`/calls/one?domain=one.example.com&call=${call}`)).call.hungUp, "Ana Reyes");
  for (const query of ["domain=two.example.com&call=7", "domain=one.example.com&call=8", "domain=one.example.com&call=nobody%40pbx", "domain=three.example.com&call=7"]) assert.equal((await web(`/calls/one?${query}`)).status, 404, query);
  assert.equal((await web("/calls/one?domain=one.example.com")).status, 422);
  assert.ok(readFileSync(AUDIT, "utf8").includes('"call_opened"'));
});
