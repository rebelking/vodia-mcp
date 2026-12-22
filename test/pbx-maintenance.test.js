// Against the real server: updating and restarting the PBX through its own API, on a simulated PBX that acts like 70.10.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { proof, signInWithCode } from "./second-factor-helper.js";
import { makeCerts } from "./certs-helper.js";
import { systemSettingsChange, tenantNamesOf } from "../admin.js";
import { takeSnapshot } from "../snapshots-v1.js";

const certs = makeCerts();
const dir = mkdtempSync(join(tmpdir(), "vodia-maint-")), port = 43500 + (process.pid % 900), base = `http://127.0.0.1:${port}`;
const PASSWORD = "a long password", saves = [];
// The shape a real PBX 70.10 answers with: numbered, not a list.
let domains = { 1: { name: "one.example.com", alias: ["one.example.com"] }, 2: { name: "two.example.com", alias: ["two.example.com"] } };
let usersFail = false;
const users = { "one.example.com": ["100", "101"], "two.example.com": ["200"] };
const config = { version: "70.10", log_keep: "3", log_sip_dialog: "false", session_timeout: "3600", ip_https_port: "443", email_pass: false, sys_name: "Vodia", acme_url: "" };
const pbx = createServer((req, res) => {
  let data = ""; req.on("data", (part) => { data += part; }); req.on("end", () => {
    const path = decodeURIComponent(new URL(req.url, "http://pbx").pathname), json = (value) => { res.setHeader("content-type", "application/json"); res.end(JSON.stringify(value)); };
    if (down) return req.socket.destroy();
    if (path === "/admin/reboot.htm") { pageReads.push(req.method); if (!pageWorks) { res.statusCode = 302; res.setHeader("location", "/login.htm"); return res.end(); } res.setHeader("content-type", "text/html"); return res.end(PAGE); }
    if (path === "/rest/system/swupdate" && req.method === "POST") { installs.push(JSON.parse(data).url); polls = 0; return json(true); }
    if (path === "/rest/system/swupdate") {
      if (!installs.length) return json({ total: 0, done: 0, initiated: false, finished: false, success: false });
      polls++;
      if (polls === 2) return req.socket.destroy(); // one lost answer while it unpacks
      return json(polls < 3 ? { total: 5, done: 3, initiated: true, finished: false, success: false } : { total: 5, done: 5, initiated: true, finished: true, success: updateWorks });
    }
    if (path === "/rest/system/config" && req.method === "POST" && JSON.parse(data).reboot_event === "force") {
      restarts.push(JSON.parse(data)); if (deaf) return json({});
      down = true; setTimeout(() => { down = false; started = Date.now(); if (installs.length) version = /version-([\d.]+)\.xml/.exec(installs.at(-1))[1]; installs.length = 0; }, 1200);
      return req.socket.destroy(); // it ends before it answers
    }
    if (path === "/rest/system/config" && req.method === "POST") { const body = JSON.parse(data); saves.push(body); for (const [k, v] of Object.entries(body)) if (k !== "email_pass") config[k] = v; return json({}); }
    if (path === "/rest/system/config") return json(config);
    if (path.replace(/\/$/, "") === "/rest/system/snapshot") {
      const at = new URL(req.url, "http://pbx"), id = at.searchParams.get("id"), name = at.searchParams.get("name");
      if (id) { restored.push(id); return json({}); }
      if (!name) return json(rows);
      made.push(name);
      if (mode === "refuse") { res.statusCode = 500; return res.end("no"); }
      if (mode === "error") return res.end("\u001b[0;31m[ERROR]\u001b[0m Not enough disk space\n");
      if (mode === "silent") return res.end("");
      rows.push({ name, time: 1797904177, state: mode === "slow" ? "running" : "completed" });
      if (mode === "drop") return req.socket.destroy();
      if (mode === "slow") setTimeout(() => { rows.at(-1).state = "completed"; }, 1500);
      res.setHeader("content-type", "application/json");
      res.write(`\u001b[0;34m[INFO]\u001b[0m Disk space check passed. Available: 36%\n[INFO] Creating snapshot '${name}' from '/usr/local/pbx'...\n`);
      for (let n = 0; n < 30; n++) res.write("\r    652,978,267 100%   60.91MB/s    0:00:10 (xfr#14884, to-chk=0/15042)".repeat(1400)); // about 3 MB, over the normal limit
      return res.end(`\n\u001b[0;32m[SUCCESS]\u001b[0m Snapshot '${name}' created successfully\n\u001b[0;34m[INFO]\u001b[0m Size: 675M, Duration: 11s\n`);
    }
    if (path === "/rest/system/domains") return json(domains);
    if (path === "/rest/system/status") return json({ version: `${version} (Debian64)`, uptime: Math.floor((Date.now() - started) / 1000), current_calls: 2 });
    if (path === "/rest/system/certs") return json({ 1: { id: 1, type: "domain", subject: "*.example.com", public: certs["leaf.pem"] + certs["int.pem"], private: certs["leaf.key"] }, 2: { id: 2, type: "domain", subject: "gone.example.org", public: certs["leaf.pem"], private: certs["other.key"] } });
    const list = /^\/rest\/domain\/([^/]+)\/users$/.exec(path);
    if (list) { if (usersFail) { res.statusCode = 500; return res.end("no"); } return json((users[list[1]] || []).map((name) => ({ name, usertype: "extensions" }))); }
    const one = /^\/rest\/domain\/([^/]+)\/user_settings\/([^/]+)$/.exec(path);
    if (one) return json({ alias: [one[2]], password: `sip-secret-${one[2]}` });
    if (/\/extensions$/.test(path)) return json([{ name: "100" }]);
    json({});
  });
});
const rows = [{ name: "snapshot-20260330-1523", time: 1774898604, state: "completed" }], made = [], restored = []; let mode = "ok";
const STUB = "const real = globalThis.fetch; globalThis.fetch = (u, o) => { const s = String(u?.url || u); if (s === \"https://cdn.vodia.net/builds/pbx/versions.json\") return Promise.resolve(Response.json([[\"69.5.26\"],[\"70.10\"],[\"70.12\"]].map(([name]) => ({ name, url: `https://cdn.vodia.net/builds/pbx/version-${name}.xml`, date: \"18 Dec 2026\", notes: \"https://doc.vodia.com/docs/releasenotes700\" })))); if (/^https:\\/\\/(cdn\\.vodia\\.net|portal\\.vodia\\.com)\\//.test(s)) return Promise.resolve(new Response(\"<file/>\", { status: /70\\.1[02]\\.xml$/.test(s) ? 200 : 404 })); return real(u, o); };";
const PAGE = `<select id="lang"><option value="en">English</option></select><pbx-select id="reboot_event"><option value="">No reboot</option><option value="next">When no calls are active, checked every 15 minutes</option><option value="wait">At midnight</option><option value="force">Disconnect all calls and restart</option><option value="noreg">When no phone is registered</option><option value="x;y">bad</option></pbx-select><select name="reboot_action"><option value="exit" selected>End the PBX process</option><option value="reboot">The whole server</option><option value="reset">Reset to factory default and reboot</option></select>`;
const pageReads = []; let pageWorks = true;
const installs = [], restarts = []; let down = false, deaf = false, updateWorks = true, polls = 0, version = "70.10", started = Date.now() - 400000000;
let env, server, admin, cookie, csrf;
const cli = (...args) => execFileSync(process.execPath, ["auth-cli.js", ...args], { env: { ...env, VODIA_BOOTSTRAP_PASSWORD: PASSWORD }, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
const web = async (path, body) => { const reply = await fetch(base + "/setup-api" + path, { method: body ? "POST" : "GET", headers: { "content-type": "application/json", origin: base, cookie: cookie || "", "x-setup-csrf": csrf || "" }, ...(body ? { body: JSON.stringify(body) } : {}) }); return { status: reply.status, cookie: reply.headers.get("set-cookie"), ...(await reply.json()) }; };
async function rpc(token, method, params) {
  const reply = await fetch(base + "/mcp-admin", { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${token}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  const raw = await reply.text(), line = raw.startsWith("{") ? raw : raw.split("\n").find((item) => item.startsWith("data: ")).slice(6);
  return JSON.parse(line).result;
}
const call = async (name, args) => { const result = await rpc(admin, "tools/call", { name, arguments: args }); return { bad: Boolean(result.isError), text: result.content.map((item) => item.text).join("\n"), data: result.structuredContent?.data, all: JSON.stringify(result) }; };
const waiting = async () => (await web("/approvals")).waiting;
const approve = (item) => web("/approvals/decide", { id: item.id, seal: item.seal, yes: true, proof: proof(PASSWORD) });
const auditLog = () => readFileSync(join(dir, "audit.jsonl"), "utf8");

test.before(async () => {
  await new Promise((done) => pbx.listen(0, "127.0.0.1", done));
  env = { PATH: process.env.PATH, PUBLIC_BASE_URL: base, PORT: String(port), DB_PATH: join(dir, "auth.db"), SESSION_SECRET: "x".repeat(40), ADMIN_TOKEN: "admin-token", MCP_BEARER_TOKEN: "local-token",
    VODIA_ADMIN_PROFILE: "full", NODE_OPTIONS: `--import data:text/javascript,${encodeURIComponent(STUB)}`, VODIA_SNAPSHOT_DIR: join(dir, "snapshots"), VODIA_AUDIT_LOG: join(dir, "audit.jsonl"),
    VODIA_URL: `http://127.0.0.1:${pbx.address().port}`, VODIA_USER: "u", VODIA_PASS: "p",
    VODIA_PROVIDER_CONNECTION_STORE: join(dir, "p.enc"), VODIA_PROVIDER_CONNECTION_KEY_FILE: join(dir, "p.key"), VODIA_LEARNING_STORE: join(dir, "l.json"), VODIA_MSP_AUTHZ_DB: join(dir, "m.db") };
  server = spawn(process.execPath, ["http.js"], { env, stdio: ["ignore", "ignore", process.env.SHOW ? "inherit" : "ignore"] });
  for (let i = 0; ; i++) { try { if ((await fetch(`${base}/health`)).ok) break; } catch {} if (i > 400) throw new Error("server did not start"); await new Promise((done) => setTimeout(done, 100)); }
  admin = /"(?:token|pat|value)":\s*"([^"]+)"/.exec(cli("create-pat", "--user-id", JSON.parse(cli("create-admin", "--email", "owner@example.com", "--name", "Owner")).id, "--name", "t", "--scopes", "mcp:read,mcp:admin"))[1];
  const signedIn = await signInWithCode(web, { email: "owner@example.com", password: PASSWORD });
  cookie = signedIn.cookie.split(";")[0]; csrf = signedIn.csrf;
  assert.equal((await web("/changes", { on: true, proof: proof(PASSWORD) })).changes, true);
});
test.after(() => { server.kill(); pbx.close(); rmSync(dir, { recursive: true, force: true }); });



import { compareVersions, followUpdate, readVersions, restartNow, sameVersion, trustedBuildUrl } from "../pbx-maintenance-v1.js";
const apply = async (p) => {
  const args = { change_id: p.data.changeId, confirmation: p.data.requiredConfirmation };
  const first = await call("apply_maintenance_change", args); assert.match(first.text, /NOT DONE YET/, first.text);
  await approve((await waiting()).at(-1)); let done;
  do { done = await call("apply_maintenance_change", args); } while (/STILL APPLYING/.test(done.text));
  return done;
};

test("with System-wide changes off, nothing can be planned", async () => {
  assert.ok((await call("plan_pbx_restart", { when: "force", type: "exit", reason: "test" })).bad);
  assert.ok((await call("plan_software_update", { version: "70.12", reason: "test" })).bad);
  const on = await web("/permissions", { name: "system", on: true, minutes: 60, proof: proof(PASSWORD) });
  assert.equal(on.permissions?.system?.on ?? on.status === 200, true, JSON.stringify(on).slice(0, 300));
});

test("a restart needs no setup, shows the calls, is sent once and is proven by the uptime", async () => {
  const p = await call("plan_pbx_restart", { when: "force", type: "exit", reason: "test" });
  assert.equal(p.bad, false, p.text); assert.equal(p.data.rows.find((r) => /Calls/.test(r.name)).before, "2");
  const done = await apply(p);
  assert.equal(done.bad, false, done.text); assert.match(done.text, /The PBX restarted.*back after \d+ s/);
  assert.deepEqual(restarts, [{ reboot_event: "force", reboot_action: "exit" }]);
});

test("a restart cannot be slipped in as a plain setting", async () => {
  const n = restarts.length;
  const a = await call("plan_update_system_settings", { changes: { reboot_event: "force" }, reason: "test" });
  const b = await call("plan_vodia_change", { operation_id: "post_rest_system_config", body: { reboot_event: "wait", log_keep: "4" }, reason: "test" });
  assert.ok(a.bad); assert.ok(b.bad); assert.match(b.text, /choose_pbx_restart/); assert.equal(restarts.length, n);
});

test("an update installs from Vodia, restarts and checks the version; older ones are refused", async () => {
  const status = await call("get_software_status", {});
  assert.deepEqual(status.data.newer, ["70.12"]); assert.match(status.data.releaseNotes, /releasenotes700/);
  assert.match((await call("plan_software_update", { version: "69.5.26", reason: "back" })).text, /damage its data/);
  const n = restarts.length, p = await call("plan_software_update", { version: "70.12", reason: "newest" });
  assert.equal(p.bad, false, p.text);
  const done = await apply(p);
  assert.equal(done.bad, false, done.text); assert.match(done.text, /The PBX runs 70\.12.*before: 70\.10/); assert.equal(restarts.length, n + 1);
});

test("a failed install is an error and nothing is restarted", async () => {
  updateWorks = false; const n = restarts.length;
  const done = await apply(await call("plan_software_update", { version: "70.12", reason: "again" }));
  assert.match(done.text, /did not succeed, so it was not restarted/); assert.equal(restarts.length, n); installs.length = 0;
});

test("no restart is claimed when the uptime just keeps counting, and a refusal is an error", async () => {
  const born = Date.now() - 9000, status = async () => ({ uptime: Math.floor((Date.now() - born) / 1000) });
  assert.deepEqual(await restartNow({ send: async () => {}, status, maxMs: 700, everyMs: 100 }), { restarted: false, back: false });
  await assert.rejects(restartNow({ send: async () => { throw new Error("Vodia API POST x returned HTTP 403: no"); }, status }), /403/);
  assert.equal((await followUpdate(async () => ({ finished: false }), { maxMs: 200, everyMs: 50 })).finished, false);
});

test("only Vodia's own build addresses are used, and versions compare as numbers", () => {
  assert.ok(trustedBuildUrl("https://cdn.vodia.net/builds/pbx/version-70.10.xml")); assert.ok(trustedBuildUrl("https://portal.vodia.com/downloads/pbx/version-68.0.45.xml"));
  for (const u of ["http://cdn.vodia.net/builds/pbx/version-70.10.xml", "https://cdn.vodia.net.evil.com/builds/pbx/version-1.xml", "https://evil.com/builds/pbx/version-1.xml", "https://cdn.vodia.net/x.xml", "https://a@cdn.vodia.net/builds/pbx/version-1.xml"]) assert.equal(trustedBuildUrl(u), null, u);
  assert.equal(readVersions([{ name: "70.10", url: "https://evil.com/version-70.10.xml" }]).length, 0);
  assert.ok(compareVersions("70.10", "70.9") > 0); assert.ok(sameVersion("70.10 (Debian64)", "70.10")); assert.ok(compareVersions("69.5.26", "70.3") < 0);
});

import { readRestartPage, restartNote } from "../pbx-maintenance-v1.js";
test("the restart card shows this PBX's own choices, the calls, and changes nothing", async () => {
  const n = saves.length + restarts.length, seen = await call("choose_pbx_restart", {});
  assert.equal(seen.bad, false, seen.text);
  assert.deepEqual(seen.data.when.map((o) => o.value), ["", "next", "wait", "force", "noreg"]);
  assert.deepEqual(seen.data.type.map((o) => o.label), ["End the PBX process", "The whole server"]);
  assert.equal(seen.data.calls, 2); assert.equal(seen.data.waiting, null); assert.match(seen.data.when[1].note, /1 to 15 minutes/);
  assert.equal(saves.length + restarts.length, n); assert.ok(pageReads.every((m) => m === "GET"));
});

test("a restart that waits is saved and read back, never called done, and can be cancelled", async () => {
  config.reboot_event = ""; config.reboot_action = "exit";
  const p = await call("plan_pbx_restart", { when: "wait", type: "reboot", reason: "test" }); assert.equal(p.bad, false, p.text);
  const done = await apply(p);
  assert.equal(done.bad, false, done.text); assert.match(done.text, /not restarted yet/); assert.deepEqual(saves.at(-1), { reboot_event: "wait", reboot_action: "reboot" });
  assert.equal((await call("choose_pbx_restart", {})).data.waiting.whenLabel, "At midnight");
  const c = await call("plan_pbx_restart", { when: "", reason: "test" }); assert.equal(c.bad, false, c.text);
  assert.match((await apply(c)).text, /cancelled/); assert.equal(config.reboot_event, "");
  assert.ok((await call("plan_pbx_restart", { when: "", reason: "test" })).bad);
  assert.ok((await call("plan_pbx_restart", { when: "wait", reason: "test" })).bad, "what to restart is asked");
});

test("without the PBX's page only the proven restart is offered; nothing is guessed", async () => {
  pageWorks = false;
  const seen = await call("choose_pbx_restart", {});
  assert.deepEqual(seen.data.when.map((o) => o.value), ["force"]); assert.equal(seen.data.fromPage, false);
  assert.ok((await call("plan_pbx_restart", { when: "wait", type: "exit", reason: "test" })).bad);
  pageWorks = true;
  const radio = readRestartPage('<input type="radio" name="e" id="a" value=""><label for="a">No reboot</label><input type="radio" name="e" id="b" value="force"><label for="b">Now</label><input type="radio" name="t" id="c" value="exit"><label for="c">PBX</label>');
  assert.deepEqual(radio.when.map((o) => o.label), ["No reboot", "Now"]); assert.equal(radio.fromPage, true);
  assert.match(restartNote({ value: "tonight", label: "Wait until midnight" }), /midnight/); assert.match(restartNote({ value: "wait", label: "Restart when idle" }), /15 minutes/);
});

test("a factory reset is never offered, planned or saved as a setting", async () => {
  const seen = await call("choose_pbx_restart", {}); assert.doesNotMatch(seen.all, /factory|"reset"/i);
  const n = saves.length + restarts.length;
  for (const when of ["force", "wait"]) assert.ok((await call("plan_pbx_restart", { when, type: "reset", reason: "test" })).bad);
  for (const changes of [{ reboot_action: "reset" }, { reboot_action: "exit" }]) assert.ok((await call("plan_update_system_settings", { changes, reason: "test" })).bad);
  assert.ok((await call("plan_vodia_change", { operation_id: "post_rest_system_config", body: { reboot_action: "reset" }, reason: "test" })).bad);
  assert.equal(saves.length + restarts.length, n);
  const odd = readRestartPage('<select id="a"><option value="force">Now</option></select><select id="b"><option value="exit">PBX</option><option value="reboot">Factory reset</option><option value="wipe">New</option></select>');
  assert.deepEqual(odd.type.map((o) => o.value), ["exit"]);
});
