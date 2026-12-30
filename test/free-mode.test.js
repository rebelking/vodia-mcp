// Free mode against the real server: every change runs with no approval link and no card, a snapshot
// is taken before each delete, and the snapshot puts the deleted accounts back.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, readdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { proof, signInWithCode } from "./second-factor-helper.js";

const dir = mkdtempSync(join(tmpdir(), "vodia-free-")), port = 36100 + (process.pid % 900), base = `http://127.0.0.1:${port}`;
const PASSWORD = "a long password", deletes = [], creates = [], saves = [];
const T = "one.example.com";
const accounts = new Map([...[7101, 7102, 7103].map((n) => [String(n), { alias: [String(n)], first_name: `Test ${n}`, display_name: "Person", password: `sip-secret-${n}`, cfa: "" }])]);
const pbx = createServer((req, res) => {
  let data = ""; req.on("data", (part) => { data += part; }); req.on("end", () => {
    const at = new URL(req.url, "http://pbx"), json = (value) => { res.setHeader("content-type", "application/json"); res.end(JSON.stringify(value)); };
    const del = /^\/rest\/domain\/one\.example\.com\/addacc\/([^/]+)$/.exec(at.pathname);
    if (req.method === "DELETE" && del) { const ext = decodeURIComponent(del[1]); deletes.push(ext); accounts.delete(ext); return json({}); }
    if (req.method === "POST" && at.pathname === `/rest/domain/${T}/addacc`) { const body = JSON.parse(data); const ext = body.account_ext || body.account; creates.push(body); accounts.set(ext, { alias: [ext] }); return json({}); }
    const one = /^\/rest\/domain\/one\.example\.com\/user_settings\/([^/]+)$/.exec(at.pathname);
    if (one) {
      const ext = decodeURIComponent(one[1]), row = accounts.get(ext);
      if (req.method === "POST") { const body = JSON.parse(data); saves.push({ ext, body }); accounts.set(ext, { ...(row || {}), ...body }); return json(accounts.get(ext)); }
      if (!row) { res.statusCode = 404; return res.end(""); }
      return json(row);
    }
    if (at.pathname === `/rest/domain/${T}/users`) return json([...accounts.keys()].map((name) => ({ name, usertype: "extensions" })));
    if (at.pathname === "/rest/system/status") return json({ version: "70.3.2", registrations: 12 });
    if (at.pathname === "/rest/system/snapshot") return json([{ name: "snapshot-20260330-1523", time: 1774898604, state: "completed" }]);
    json(req.url.endsWith("/domains") ? { 1: { name: T } } : {});
  });
});
let env, server, admin, cookie, csrf;
const cli = (...args) => execFileSync(process.execPath, ["auth-cli.js", ...args], { env: { ...env, VODIA_BOOTSTRAP_PASSWORD: PASSWORD }, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
const web = async (path, body) => { const reply = await fetch(base + "/setup-api" + path, { method: body ? "POST" : "GET", headers: { "content-type": "application/json", origin: base, cookie: cookie || "", "x-setup-csrf": csrf || "" }, ...(body ? { body: JSON.stringify(body) } : {}) }); return { status: reply.status, cookie: reply.headers.get("set-cookie"), ...(await reply.json()) }; };
async function rpc(token, method, params) {
  const reply = await fetch(base + "/mcp-admin", { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${token}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  const raw = await reply.text(), line = raw.startsWith("{") ? raw : raw.split("\n").find((item) => item.startsWith("data: ")).slice(6);
  return JSON.parse(line).result;
}
const call = async (name, args) => { const result = await rpc(admin, "tools/call", { name, arguments: args }); return { bad: Boolean(result.isError), text: result.content.map((item) => item.text).join("\n"), data: result.structuredContent?.data }; };

const approvals = async () => (await call("get_connector_info", {})).data.admin.approvals;

test.before(async () => {
  await new Promise((done) => pbx.listen(0, "127.0.0.1", done));
  env = { PATH: process.env.PATH, PUBLIC_BASE_URL: base, PORT: String(port), DB_PATH: join(dir, "auth.db"), SESSION_SECRET: "x".repeat(40), ADMIN_TOKEN: "admin-token", MCP_BEARER_TOKEN: "local-token",
    VODIA_ADMIN_PROFILE: "full", VODIA_SNAPSHOT_DIR: join(dir, "snapshots"),
    VODIA_URL: `http://127.0.0.1:${pbx.address().port}`, VODIA_USER: "u", VODIA_PASS: "p",
    VODIA_PROVIDER_CONNECTION_STORE: join(dir, "p.enc"), VODIA_PROVIDER_CONNECTION_KEY_FILE: join(dir, "p.key"), VODIA_LEARNING_STORE: join(dir, "l.json"), VODIA_MSP_AUTHZ_DB: join(dir, "m.db") };
  server = spawn(process.execPath, ["http.js"], { env, stdio: "ignore" });
  for (let i = 0; ; i++) { try { if ((await fetch(`${base}/health`)).ok) break; } catch {} if (i > 100) throw new Error("server did not start"); await new Promise((done) => setTimeout(done, 100)); }
  admin = /"(?:token|pat|value)":\s*"([^"]+)"/.exec(cli("create-pat", "--user-id", JSON.parse(cli("create-admin", "--email", "owner@example.com", "--name", "Owner")).id, "--name", "t", "--scopes", "mcp:read,mcp:admin"))[1];
  const signedIn = await signInWithCode(web, { email: "owner@example.com", password: PASSWORD });
  cookie = signedIn.cookie.split(";")[0]; csrf = signedIn.csrf;
});
test.after(() => { server.kill(); pbx.close(); rmSync(dir, { recursive: true, force: true }); });

test("with deletes off, a delete cannot even be planned", async () => {
  const made = await call("plan_delete_accounts", { domain: T, accounts: "7101-7103", reason: "test" });
  assert.ok(made.bad); assert.equal(deletes.length, 0);
});

let snapshotId;
test("free mode: a range is deleted with no link and no card, after a snapshot", async () => {
  const on = await web("/work-freely", { on: true, minutes: 15, proof: proof(PASSWORD) });
  assert.equal(on.ok, true, JSON.stringify(on)); assert.equal(on.freeMode.on, true);
  // The status an AI app reads must not promise to ask for something that runs right away.
  const said = await approvals();
  assert.equal(said.workingFreely.on, true); assert.ok(said.workingFreely.until);
  assert.deepEqual(said.alwaysAsks, ["AWS changes", "Deleting MSP customers"]);
  assert.equal(said.switches.sensitive.result, "runs now"); assert.match(said.switches.sensitive.why, /working freely/);
  const made = await call("plan_delete_accounts", { domain: T, accounts: "7101-7103", reason: "free mode test" });
  assert.equal(made.bad, false, made.text);
  const done = await call("apply_delete_accounts", { change_id: made.data.changeId, confirmation: made.data.requiredConfirmation });
  assert.equal(done.bad, false, done.text);
  assert.doesNotMatch(done.text, /NOT DONE YET|approve/i);
  assert.deepEqual(deletes, ["7101", "7102", "7103"]);
  assert.equal(done.data.receipt.quiet, true, "no card in free mode");
  assert.match(done.text, /Deleted 3 accounts \(7101, 7102, 7103\) on one\.example\.com\. Snapshot snap-/);
  snapshotId = done.data.snapshot.id;
  // The snapshot file is encrypted: the SIP password is not readable on disk.
  const files = readdirSync(join(dir, "snapshots"));
  assert.ok(files.includes(`${snapshotId}.snap`));
  assert.doesNotMatch(readFileSync(join(dir, "snapshots", `${snapshotId}.snap`)).toString("latin1"), /sip-secret/);
  assert.doesNotMatch(readFileSync(join(dir, "snapshots", `${snapshotId}.json`), "utf8"), /sip-secret/);
});

test("the snapshot puts the deleted accounts back, passwords included, and never shows them", async () => {
  const listed = await call("list_snapshots", {});
  assert.equal(listed.bad, false, listed.text);
  assert.equal(listed.data.mcpSnapshots[0].id, snapshotId); assert.equal(listed.data.pbxSnapshots.length, 1);
  assert.doesNotMatch(listed.text, /sip-secret/);
  const made = await call("plan_snapshot_action", { action: "restore", snapshot_id: snapshotId, reason: "undo the test delete" });
  assert.equal(made.bad, false, made.text); assert.doesNotMatch(made.text, /sip-secret/);
  const done = await call("apply_maintenance_change", { change_id: made.data.changeId, confirmation: made.data.requiredConfirmation });
  assert.equal(done.bad, false, done.text); assert.doesNotMatch(done.text, /sip-secret|NOT DONE YET/);
  assert.deepEqual(creates.map((c) => c.account_ext), ["7101", "7102", "7103"]);
  assert.equal(accounts.get("7102").password, "sip-secret-7102");
  assert.equal(accounts.get("7102").first_name, "Test 7102");
});

test("one account can be restored on its own, and a snapshot can be taken by hand", async () => {
  const taken = await call("take_snapshot", { scope: "accounts", domain: T, accounts: "7101,7102" });
  assert.equal(taken.bad, false, taken.text); assert.equal(taken.data.count, 2);
  const made = await call("plan_snapshot_action", { action: "restore", snapshot_id: taken.data.id, account: "7102", reason: "one only" });
  assert.equal(made.bad, false, made.text); assert.equal(made.data.rows.length, 1);
  const before = saves.length;
  assert.equal((await call("apply_maintenance_change", { change_id: made.data.changeId, confirmation: made.data.requiredConfirmation })).bad, false);
  assert.equal(saves.length, before + 1); assert.equal(saves.at(-1).ext, "7102");
});

test("a restart is only planned with a choice the PBX has", async () => {
  const made = await call("plan_pbx_restart", { when: "tomorrow", type: "exit", reason: "test" });
  assert.ok(made.bad); assert.match(made.text, /no restart choice/);
});

test("turning free mode off brings the approval link back", async () => {
  const off = await web("/work-freely", { on: false });
  assert.equal(off.freeMode.on, false);
  const said = await approvals();
  assert.equal(said.workingFreely.on, false);
  for (const name of ["Creating tenants", "DNS changes", "OpenAI webhooks"]) assert.ok(said.alwaysAsks.includes(name), name);
  const made = await call("take_snapshot", { scope: "tenant", domain: T });
  assert.equal(made.bad, false, made.text);
  // Free mode had turned Sensitive settings on. It is off again, so a restore can't even be planned until a person allows it.
  const refused = await call("plan_snapshot_action", { action: "restore", snapshot_id: made.data.id, reason: "check asking" });
  assert.ok(refused.bad); assert.match(refused.text, /Sensitive settings/);
  assert.equal((await web("/permissions", { name: "sensitive", on: true, minutes: 15, proof: proof(PASSWORD) })).ok, true);
  const restore = await call("plan_snapshot_action", { action: "restore", snapshot_id: made.data.id, reason: "check asking" });
  assert.equal(restore.bad, false, restore.text);
  const applied = await call("apply_maintenance_change", { change_id: restore.data.changeId, confirmation: restore.data.requiredConfirmation });
  assert.match(applied.text, /NOT DONE YET/);
  const del = await call("plan_delete_accounts", { domain: T, accounts: "7103", reason: "deletes went back off" });
  assert.ok(del.bad, "the deletes switch free mode turned on is off again");
});
