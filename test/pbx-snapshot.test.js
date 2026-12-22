// Against the real server: making a PBX system snapshot needs a person, and no read tool can make or restore one.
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
const dir = mkdtempSync(join(tmpdir(), "vodia-snap-")), port = 42300 + (process.pid % 900), base = `http://127.0.0.1:${port}`;
const PASSWORD = "a long password", saves = [];
// The shape a real PBX 70.10 answers with: numbered, not a list.
let domains = { 1: { name: "one.example.com", alias: ["one.example.com"] }, 2: { name: "two.example.com", alias: ["two.example.com"] } };
let usersFail = false;
const users = { "one.example.com": ["100", "101"], "two.example.com": ["200"] };
const config = { version: "70.10", log_keep: "3", log_sip_dialog: "false", session_timeout: "3600", ip_https_port: "443", email_pass: false, sys_name: "Vodia", acme_url: "" };
const pbx = createServer((req, res) => {
  let data = ""; req.on("data", (part) => { data += part; }); req.on("end", () => {
    const path = decodeURIComponent(new URL(req.url, "http://pbx").pathname), json = (value) => { res.setHeader("content-type", "application/json"); res.end(JSON.stringify(value)); };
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
    if (path === "/rest/system/status") return json({ version: "70.10 (Debian64)" });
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
    VODIA_ADMIN_PROFILE: "full", VODIA_SNAPSHOT_DIR: join(dir, "snapshots"), VODIA_AUDIT_LOG: join(dir, "audit.jsonl"),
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


import { newSnapshotName, readProgress, validSnapshotName, createPbxSnapshot } from "../pbx-snapshots-v1.js";
import { assertNotAction, assertPlainRead } from "../read-guard-v1.js";
const plan = (extra = {}) => call("plan_snapshot_action", { action: "create", reason: "before a change", ...extra });
const apply = (p) => call("apply_maintenance_change", { change_id: p.data.changeId, confirmation: p.data.requiredConfirmation });

test("no read tool can restore or make a PBX snapshot, whatever it is called", async () => {
  for (const tool of ["read_vodia_api", "read_vodia_resource"]) for (const query_params of [{ id: "snapshot-20260330-1523" }, { name: "x" }, { ID: "x" }]) {
    assert.ok((await call(tool, { operation_id: "get_rest_system_snapshot_2", query_params })).bad, `${tool} ${JSON.stringify(query_params)}`);
  }
  for (const [path, path_parameters, path_params] of [["/rest/system/snapshot", [], {}], ["/rest/system/{page}", ["page"], { page: "snapshot" }], ["/rest/system/snapshot/", [], {}]]) {
    const lesson = { name: "Read backups", description: "Read the list of backups", method: "GET", path, path_parameters, query_parameters: ["id"], input_parameters: [], body_template: {}, pbx_version: "70.10", evidence_source: "admin page network log", evidence_note: "Seen as a 200 in the admin page network log" };
    let taught = await call("propose_learned_operation", lesson);
    if (/NOT DONE YET/.test(taught.text)) { await approve((await waiting()).at(-1)); taught = await call("propose_learned_operation", lesson); }
    if (path.endsWith("/")) { assert.ok(taught.bad); continue; }
    assert.equal(taught.bad, false, taught.text);
    const ran = await call("test_learned_read", { operation_id: taught.data.operationId, path_params, query_params: { id: "snapshot-20260330-1523" } });
    assert.ok(ran.bad); assert.match(ran.text, /Blocked/);
  }
  assert.deepEqual(restored, []); assert.deepEqual(made, []);
  assert.equal((await call("list_snapshots", {})).data.pbxSnapshots.length, 1);
  assert.equal((await call("read_vodia_api", { operation_id: "get_rest_system_snapshot_2" })).bad, false);
});

test("the guard sees through other spellings, and taught reads cannot reach known actions", () => {
  for (const u of ["/rest/system/snapshot?id=a", "/rest/system//snapshot/?name=a", "/REST/System/Snapshot?x=1", "/rest/system/%73napshot?id=a"]) assert.throws(() => assertPlainRead(`http://pbx${u}`), /Blocked/, u);
  assertPlainRead("http://pbx/rest/system/snapshot"); assertPlainRead("http://pbx/rest/domain/a.b/cdr?id=1");
  const ops = [{ operationId: "sync", method: "GET", risk: "elevated", callable: true, path: "/rest/user/{account}/check-sync" }, { operationId: "ok", method: "GET", risk: "read", callable: true, path: "/rest/user/{account}/dnd" }];
  assert.throws(() => assertNotAction("http://pbx/rest/user/2001@a.b/check-sync?reboot=true", ops), /sync/);
  assertNotAction("http://pbx/rest/user/2001@a.b/dnd", ops);
});

test("a PBX snapshot is planned, waits for a person, is made once and is checked in the list", async () => {
  const p = await plan({ snapshot_id: "before-upgrade" });
  assert.equal(p.bad, false, p.text); assert.match(p.data.requiredConfirmation, /CREATE PBX SNAPSHOT before-upgrade/);
  assert.match((await apply(p)).text, /NOT DONE YET/); assert.deepEqual(made, []);
  const item = (await waiting()).at(-1); await approve(item);
  const done = await apply(p);
  assert.equal(done.bad, false, done.text); assert.match(done.text, /saved on the PBX/); assert.match(done.text, /675M/);
  assert.doesNotMatch(done.all, /xfr#/); assert.deepEqual(made, ["before-upgrade"]); assert.deepEqual(restored, []);
  assert.match((await plan({ snapshot_id: "before-upgrade" })).text, /already has/);
});

test("names that could upset the PBX's script are refused, and a name is made up when none is given", async () => {
  for (const snapshot_id of ["a b", "x;reboot", "$(id)", "../x", "-rf", "a..b", "a'b", "x".repeat(65)]) assert.ok((await plan({ snapshot_id })).bad, snapshot_id);
  assert.equal(newSnapshotName(new Date("2026-12-22T01:49:37Z")), "MCP-snapshot-20261222-014937"); assert.ok(validSnapshotName(newSnapshotName()));
  assert.ok((await call("plan_snapshot_action", { action: "restore", reason: "no name" })).bad);
});

test("a failure is never reported as saved, and the snapshot is never asked for twice", async () => {
  const run = (name, m, maxMs = 6000) => { mode = m; return createPbxSnapshot({ base: `http://127.0.0.1:${pbx.address().port}`, headers: {}, name, maxMs, everyMs: 100, callOperation: async () => ({ data: rows }) }); };
  await assert.rejects(run("r1", "refuse"), /HTTP 500/);
  await assert.rejects(run("r2", "error"), /Not enough disk space/);
  await assert.rejects(run("r3", "silent"), /not in the PBX's list/);
  assert.equal((await run("r4", "drop")).name, "r4");
  assert.equal((await run("r5", "slow")).name, "r5");
  for (const n of ["r1", "r2", "r3", "r4", "r5"]) assert.equal(made.filter((x) => x === n).length, 1, n);
  rows.push({ name: "stuck", time: 1, state: "running" });
  assert.match((await plan()).text, /not finished/); rows.pop(); mode = "ok";
  assert.deepEqual(readProgress("\u001b[0;31m[ERROR]\u001b[0m full\n"), { success: false, error: "full", size: null, diskSpace: null });
});
