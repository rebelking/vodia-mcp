// The permission switches on the setup page: env gives the starting state, a person flips them
// with proof, timers turn them off, and the policy follows them live, also at apply time.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { appendFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { proof, signInWithCode } from "./second-factor-helper.js";
import { join } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "vodia-perms-")), port = 37100 + (process.pid % 900), base = `http://127.0.0.1:${port}`;
const PASSWORD = "a long password", deletes = [], writes = [];
// Accounts on the stand-in PBX. 2046-2050 have a bulk-import name; 3000 is a phone that keeps re-registering.
const accounts = new Map([
  ...[2046, 2047, 2048, 2049, 2050].map((n) => [String(n), { alias: [String(n)], first_name: `Person ${n}\tp${n}@example.net\t+1202555${n}` }]),
  ["3000", { alias: ["3000"], first_name: "Desk", display_name: "Phone" }],
]);
let reg = 0;
const pbx = createServer((req, res) => {
  let data = ""; req.on("data", (part) => { data += part; }); req.on("end", () => {
    const at = new URL(req.url, "http://pbx");
    const del = /^\/rest\/domain\/one\.example\.com\/addacc\/([^/]+)$/.exec(at.pathname);
    if (req.method === "DELETE" && del) { const ext = decodeURIComponent(del[1]); deletes.push(ext); accounts.delete(ext); res.setHeader("content-type", "application/json"); return res.end("{}"); }
    if (req.method === "POST" && /\/addacc$/.test(at.pathname)) { try { const body = JSON.parse(data); for (const n of String(body.account_ext || body.account || "").split(",")) if (/^\d+$/.test(n)) accounts.set(n, { alias: [n] }); } catch {} writes.push(data); res.setHeader("content-type", "application/json"); return res.end("{}"); }
    const read = /^\/rest\/domain\/one\.example\.com\/user_settings\/([^/]+)$/.exec(at.pathname);
    if (req.method === "GET" && read) {
      const row = accounts.get(decodeURIComponent(read[1]));
      if (!row) { res.statusCode = 404; return res.end(""); }
      res.setHeader("content-type", "application/json");
      return res.end(JSON.stringify({ ...row, last_adr: `tcp:10.0.0.1:${reg++}` }));
    }
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify(req.url.endsWith("/domains") ? { 1: { name: "one.example.com" } } : {}));
  });
});
let env, server, admin, cookie, csrf;
const cli = (...args) => execFileSync(process.execPath, ["auth-cli.js", ...args], { env: { ...env, VODIA_BOOTSTRAP_PASSWORD: PASSWORD }, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
const webAs = (who) => async (path, body) => { const reply = await fetch(base + "/setup-api" + path, { method: body ? "POST" : "GET", headers: { "content-type": "application/json", origin: base, cookie: who()?.cookie || "", "x-setup-csrf": who()?.csrf || "" }, ...(body ? { body: JSON.stringify(body) } : {}) }); return { status: reply.status, cookie: reply.headers.get("set-cookie"), ...(await reply.json()) }; };
async function rpc(token, method, params) {
  const reply = await fetch(base + "/mcp-admin", { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${token}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  const raw = await reply.text(), line = raw.startsWith("{") ? raw : raw.split("\n").find((item) => item.startsWith("data: ")).slice(6);
  return JSON.parse(line).result;
}
const call = async (name, args) => { const result = await rpc(admin, "tools/call", { name, arguments: args }); return { bad: Boolean(result.isError), text: result.content.map((item) => item.text).join("\n"), data: result.structuredContent?.data }; };
const web = webAs(() => ({ cookie, csrf }));
const waiting = async () => (await web("/approvals")).waiting;
const approve = (item) => web("/approvals/decide", { id: item.id, seal: item.seal, yes: true, proof: proof(PASSWORD) });

// Stands in for the admin connections page: it opens only for the right key and says how long.
const unlocks = [];
const connections = createServer((req, res) => { let data = ""; req.on("data", (part) => { data += part; }); req.on("end", () => { const sent = JSON.parse(data || "{}"); unlocks.push(sent); if (sent.key !== "the-key") { res.statusCode = 401; return res.end("{}"); } res.setHeader("set-cookie", "vodia_admin_connections=abc; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=900"); res.setHeader("content-type", "application/json"); res.end('{"ok":true}'); }); });
test.before(async () => {
  await new Promise((done) => pbx.listen(0, "127.0.0.1", done));
  writeFileSync(join(dir, "conn.key"), "the-key\n");
  await new Promise((done) => connections.listen(0, "127.0.0.1", done));
  env = { VODIA_ADMIN_CONNECTIONS_KEY_FILE: join(dir, "conn.key"), VODIA_ADMIN_CONNECTIONS_PORT: String(connections.address().port), PATH: process.env.PATH, PUBLIC_BASE_URL: base, PORT: String(port), DB_PATH: join(dir, "auth.db"), SESSION_SECRET: "x".repeat(40), ADMIN_TOKEN: "admin-token", MCP_BEARER_TOKEN: "local-token",
    VODIA_ADMIN_PROFILE: "full", VODIA_ENABLE_DESTRUCTIVE: "true",
    VODIA_URL: `http://127.0.0.1:${pbx.address().port}`, VODIA_USER: "u", VODIA_PASS: "p",
    VODIA_PROVIDER_CONNECTION_STORE: join(dir, "p.enc"), VODIA_PROVIDER_CONNECTION_KEY_FILE: join(dir, "p.key"), VODIA_LEARNING_STORE: join(dir, "l.json"), VODIA_AUDIT_LOG: join(dir, "audit.jsonl"), VODIA_MSP_AUTHZ_DB: join(dir, "m.db") };
  server = spawn(process.execPath, ["http.js"], { env, stdio: "ignore" });
  for (let i = 0; ; i++) { try { if ((await fetch(`${base}/health`)).ok) break; } catch {} if (i > 100) throw new Error("server did not start"); await new Promise((done) => setTimeout(done, 100)); }
  admin = /"(?:token|pat|value)":\s*"([^"]+)"/.exec(cli("create-pat", "--user-id", JSON.parse(cli("create-admin", "--email", "owner@example.com", "--name", "Owner")).id, "--name", "t", "--scopes", "mcp:read,mcp:admin"))[1];
  const signedIn = await signInWithCode(web, { email: "owner@example.com", password: PASSWORD });
  cookie = signedIn.cookie.split(";")[0]; csrf = signedIn.csrf;
  assert.equal((await web("/changes", { on: true, proof: proof(PASSWORD) })).changes, true);
});
test.after(() => { connections.close(); server.kill(); pbx.close(); rmSync(dir, { recursive: true, force: true }); });


const flip = (name, on, extra = {}) => web("/permissions", { name, on, ...extra, ...(on ? { proof: proof(PASSWORD) } : {}) });
const state = async (name) => (await web("/permissions")).permissions.find((item) => item.name === name);
const sql = (query) => execFileSync(process.execPath, ["--disable-warning=ExperimentalWarning", "-e", `const {DatabaseSync}=require("node:sqlite");const d=new DatabaseSync(process.argv[1]);d.exec(process.argv[2]);d.close()`, join(dir, "auth.db"), query]);

test("the env file gives the starting state, once", async () => {
  const list = (await web("/permissions")).permissions;
  assert.deepEqual(list.map((item) => [item.name, item.on]), [["sensitive", true], ["deletes", true], ["bigdeletes", false], ["system", false]]);
  const info = await call("get_connector_info", {});
  assert.equal(info.data.admin.destructiveEnabled, true); assert.equal(info.data.admin.permissions.bigdeletes.on, false);
  assert.equal(info.data.card.state, "plain"); assert.equal(info.data.card.headline, "Server is running");
  const behind = await call("get_connector_info", { connected_build: "0.9.0+old" });
  assert.equal(behind.data.card.state, "amber"); assert.equal(behind.data.card.headline, "Refresh your connector");
  assert.match(info.data.updateNotice.running, /^1\.\d+\.\d+/); assert.match(info.data.updateNotice.refresh, /refresh/i);
});

test("turning a switch on needs proof; turning it off does not", async () => {
  const bare = await web("/permissions", { name: "system", on: true });
  assert.equal(bare.status, 428);
  assert.equal((await web("/permissions", { name: "system", on: true, proof: { password: "wrong wrong wrong" } })).status, 403);
  assert.equal((await state("system")).on, false);
  assert.equal((await flip("system", true)).ok, true);
  const on = await state("system"); assert.equal(on.on, true); assert.equal(on.changedBy, "owner@example.com");
  assert.equal((await web("/permissions", { name: "system", on: false })).ok, true);
  assert.equal((await state("system")).on, false);
});

test("with Deletes off, nothing can be planned or deleted, and the AI is told where the switch is", async () => {
  await web("/permissions", { name: "deletes", on: false });
  const made = await call("plan_delete_accounts", { domain: "one.example.com", accounts: "2046", reason: "remove" });
  assert.ok(made.bad); assert.match(made.text, /"Deletes" is turned off/); assert.match(made.text, /setup page/);
  assert.equal(deletes.length, 0);
  assert.equal((await flip("deletes", true)).ok, true);
});

test("turning a switch off stops a plan that was already approved", async () => {
  const made = await call("plan_delete_accounts", { domain: "one.example.com", accounts: "2047", reason: "remove" });
  assert.equal(made.bad, false, made.text);
  const change = { change_id: made.data.changeId, confirmation: made.data.requiredConfirmation };
  await call("apply_delete_accounts", change);
  const [item] = await waiting();
  assert.deepEqual(item.view.allowedBy.map((sw) => [sw.name, sw.on]), [["deletes", true]]);
  // The switch goes off before the person clicks Approve: the click cannot apply it.
  await web("/permissions", { name: "deletes", on: false });
  await approve(item);
  const done = await call("apply_delete_accounts", change);
  assert.ok(done.bad); assert.match(done.text, /"Deletes" is turned off/); assert.equal(deletes.length, 0);
  assert.equal((await flip("deletes", true)).ok, true);
});

test("a timer turns the switch off by itself, and it stays off", async () => {
  assert.equal((await web("/permissions", { name: "bigdeletes", on: true, minutes: 7, proof: proof(PASSWORD) })).status, 422);
  assert.equal((await flip("bigdeletes", true, { minutes: 15 })).ok, true);
  const on = await state("bigdeletes"); assert.equal(on.on, true); assert.ok(on.until > Date.now() + 14 * 60_000);
  // Pretend the 15 minutes have passed.
  sql(`UPDATE mcp_settings SET value='{"on":true,"until":${Date.now() - 1000}}' WHERE name='perm:bigdeletes'`);
  const off = await state("bigdeletes"); assert.equal(off.on, false); assert.equal(off.changedBy, "the timer");
  assert.equal((await call("get_connector_info", {})).data.admin.permissions.bigdeletes.on, false);
});

test("whole-tenant deletes need their own switch, not just Deletes", async () => {
  const made = await call("plan_vodia_change", { operation_id: "delete__rest_system_domains", body: { domain: "one.example.com" }, reason: "test" });
  assert.ok(made.bad); assert.match(made.text, /"Tenant and history deletes" is turned off/);
});

test("the command line shows and flips the switches", async () => {
  const run = (...args) => execFileSync(process.execPath, ["auth-cli.js", "allow", ...args], { env: { ...env }, encoding: "utf8" });
  assert.match(run(), /deletes\s+ON/);
  assert.match(run("system", "on", "--minutes", "60"), /system\s+ON .*until/);
  assert.equal((await state("system")).on, true); assert.equal((await state("system")).changedBy, "the server command line");
  assert.match(run("system", "off"), /system\s+off/);
});

test("'don't ask me' needs proof, and then everyday changes run without a link", async () => {
  assert.equal((await web("/no-ask", { name: "changes", noAsk: true })).status, 428);
  const before = await call("plan_create_account", { domain: "one.example.com", type: "extensions", accounts: "7300", reason: "test" });
  const change = { change_id: before.data.changeId, confirmation: before.data.confirmationRequired };
  assert.match((await call("apply_vodia_change", change)).text, /NOT DONE YET/);
  assert.equal((await web("/no-ask", { name: "changes", noAsk: true, proof: proof(PASSWORD) })).ok, true);
  const again = await call("plan_create_account", { domain: "one.example.com", type: "extensions", accounts: "7301", reason: "test" });
  const done = await call("apply_vodia_change", { change_id: again.data.changeId, confirmation: again.data.confirmationRequired });
  assert.equal(done.bad, false, done.text); assert.doesNotMatch(done.text, /NOT DONE YET/);
  // The administrator still gets the confirmation, and it says nobody was asked.
  assert.equal(done.data.receipt.approval.asked, false);
  assert.doesNotMatch(done.text, /Approved Vodia change applied/); assert.match(done.text, /applied without asking/);
  assert.equal(done.data.receipt.tenant, "one.example.com");
  assert.ok(done.data.receipt.rows.length >= 1 && done.data.receipt.headline);
  assert.match(done.text, /CONFIRMATION FOR THE ADMINISTRATOR/); assert.match(done.text, /Done without asking/);
});

test("risky changes still ask until their own switch says not to", async () => {
  // Everyday is no-ask now, but Deletes still asks.
  let made = await call("plan_delete_accounts", { domain: "one.example.com", accounts: "2048", reason: "remove" });
  let change = { change_id: made.data.changeId, confirmation: made.data.requiredConfirmation };
  assert.match((await call("apply_delete_accounts", change)).text, /NOT DONE YET/); assert.ok(!deletes.includes("2048"));
  assert.equal((await web("/no-ask", { name: "deletes", noAsk: true, proof: proof(PASSWORD) })).ok, true);
  made = await call("plan_delete_accounts", { domain: "one.example.com", accounts: "2048", reason: "remove" });
  change = { change_id: made.data.changeId, confirmation: made.data.requiredConfirmation };
  const done = await call("apply_delete_accounts", change);
  assert.equal(done.bad, false, done.text); assert.ok(deletes.includes("2048"));
});

test("turning a switch off and on again brings back the asking", async () => {
  await web("/permissions", { name: "deletes", on: false });
  assert.equal((await flip("deletes", true)).ok, true);
  assert.equal((await state("deletes")).noAsk, false);
  const made = await call("plan_delete_accounts", { domain: "one.example.com", accounts: "2049", reason: "remove" });
  assert.match((await call("apply_delete_accounts", { change_id: made.data.changeId, confirmation: made.data.requiredConfirmation })).text, /NOT DONE YET/);
  assert.ok(!deletes.includes("2049"));
  // Turning everyday changes off and on also brings back the asking.
  await web("/changes", { on: false }); await web("/changes", { on: true, proof: proof(PASSWORD) });
  assert.equal((await (await fetch(base + "/setup-api/state", { headers: { cookie } })).json()).noAskChanges, false);
});

test("get_connector_info follows the setup page: off shows off, a timer shows its end time", async () => {
  await web("/permissions", { name: "deletes", on: false });
  const off = (await call("get_connector_info", {})).data.admin;
  assert.equal(off.permissions.deletes.on, false); assert.equal(off.destructiveEnabled, false);
  assert.equal((await flip("deletes", true, { minutes: 60 })).ok, true);
  const on = (await call("get_connector_info", {})).data.admin;
  assert.equal(on.permissions.deletes.on, true); assert.ok(Date.parse(on.permissions.deletes.until) > Date.now() + 59 * 60_000);
  assert.equal((await flip("deletes", true)).ok, true);
});

test("a list of new accounts is refused in the single create and split in the batch", async () => {
  const one = await call("plan_create_account", { domain: "one.example.com", type: "extensions", accounts: "7400-7402", reason: "range test" });
  assert.ok(one.bad); assert.match(one.text, /one account per request/);
  const batch = await call("plan_account_batch", { domain: "one.example.com", reason: "range test", operations: [{ action: "create", type: "extensions", accounts: "7400-7402" }] });
  assert.equal(batch.bad, false, batch.text);
  assert.deepEqual(batch.data.operations.map((op) => op.accounts), ["7400", "7401", "7402"]);
});

test("get_connector_info shows the effective approval settings", async () => {
  const info = (await call("get_connector_info", {})).data.admin.approvals;
  assert.equal(info.available, true); assert.equal(typeof info.askBeforeEverydayChanges, "boolean");
  assert.ok(info.serverInstance.id); assert.ok(info.settingsRevision);
});

test("create with a name makes one batch plan that creates and names the account", async () => {
  const made = await call("plan_create_account", { domain: "one.example.com", type: "extensions", accounts: "7450", reason: "name test", first_name: "John", last_name: "Smith" });
  assert.equal(made.bad, false, made.text);
  assert.deepEqual(made.data.operations.map((op) => op.action), ["create", "update"]);
  assert.equal(made.data.operations[1].changes.display_name, "Smith");
  assert.equal(made.data.operations[1].changes.last_name, undefined);
});

test("connector info and the setup page agree, switch by switch, and a timer ending shows up on both", async () => {
  const pageBefore = (await web("/state")).server;
  const before = (await call("get_connector_info", {})).data.admin.approvals;
  assert.equal(pageBefore.serverInstance.id, before.serverInstance.id);
  assert.equal(pageBefore.settingsRevision, before.settingsRevision);
  assert.equal(before.serverInstance.address, base);
  for (const name of ["sensitive", "deletes", "bigdeletes", "system"]) {
    const item = before.switches[name];
    assert.ok(["runs now", "asks first", "blocked"].includes(item.result), name);
    assert.ok(item.why);
    assert.equal(item.allowedByProfile, true);
  }
  assert.ok(before.changes.changedBy);
  assert.equal(before.everydayChanges.result === "blocked", !before.changes.on);

  // Off by a person: both sides change revision and say who did it.
  await web("/permissions", { name: "deletes", on: false });
  const off = (await call("get_connector_info", {})).data.admin.approvals;
  assert.notEqual(off.settingsRevision, before.settingsRevision);
  assert.equal(off.switches.deletes.on, false);
  assert.equal(off.switches.deletes.result, "blocked");
  assert.equal(off.switches.deletes.changedBy, "owner@example.com");
  assert.equal((await web("/state")).server.settingsRevision, off.settingsRevision);

  // On with a timer, then the timer ends (moved back on disk): the connector sees it off at once.
  await web("/permissions", { name: "deletes", on: true, minutes: 15, proof: proof(PASSWORD) });
  const on = (await call("get_connector_info", {})).data.admin.approvals;
  assert.equal(on.switches.deletes.on, true); assert.ok(on.switches.deletes.until);
  assert.equal(on.switches.deletes.result, "asks first");
  const { DatabaseSync } = await import("node:sqlite").catch(() => ({}));
  if (DatabaseSync) {
    const db = new DatabaseSync(env.DB_PATH);
    db.prepare("UPDATE mcp_settings SET value=? WHERE name='perm:deletes'").run(JSON.stringify({ on: true, until: Date.now() - 1000 }));
    db.close();
    const ended = (await call("get_connector_info", {})).data.admin.approvals;
    assert.equal(ended.switches.deletes.on, false);
    assert.equal(ended.switches.deletes.changedBy, "the timer");
    assert.equal((await web("/state")).server.settingsRevision, ended.settingsRevision);
    const plan = await call("plan_delete_account", { domain: "one.example.com", account: "3000", reason: "timer check" });
    assert.equal(plan.bad, true); assert.match(plan.text, /Deletes/);
  }
  await web("/permissions", { name: "deletes", on: true, proof: proof(PASSWORD) });
});

test("a batch plan id given to apply_vodia_change says which tool to use", async () => {
  const batch = await call("plan_account_batch", { domain: "one.example.com", reason: "wrong tool test", operations: [{ action: "create", type: "extensions", accounts: "7600-7601" }] });
  assert.equal(batch.bad, false, batch.text);
  assert.match(batch.text, /apply_account_batch/);
  const wrong = await call("apply_vodia_change", { change_id: batch.data.changeId, confirmation: batch.data.requiredConfirmation });
  assert.match(wrong.text, /apply_account_batch/); assert.doesNotMatch(wrong.text, /NOT DONE YET/);
});

test("get_change_history follows a bulk delete from plan to approval to the PBX, by its change_id", async () => {
  await web("/permissions", { name: "deletes", on: true, proof: proof(PASSWORD) });
  const made = await call("plan_delete_accounts", { domain: "one.example.com", accounts: "2049-2050", reason: "audit trail" });
  assert.equal(made.bad, false, made.text);
  const change = { change_id: made.data.changeId, confirmation: made.data.requiredConfirmation };
  await call("apply_delete_accounts", change);
  const item = (await waiting()).find((row) => /2 accounts/.test(row.view.title));
  await approve(item);
  const done = await call("apply_delete_accounts", change);
  assert.equal(done.bad, false, done.text);
  const receipt = done.data.receipt;
  assert.equal(receipt.title, "Deleted accounts");
  assert.equal(receipt.tenant, "one.example.com");
  assert.equal(receipt.changeId, made.data.changeId);
  assert.deepEqual(receipt.rows.map((row) => row.label), ["Account 2049", "Account 2050"]);
  assert.ok(receipt.rows.every((row) => row.after === "deleted"));
  assert.equal(receipt.approval.asked, true); assert.equal(receipt.approval.approvedBy, "owner@example.com");
  assert.match(done.text, /Approved by owner@example.com/); assert.match(done.text, new RegExp(made.data.changeId));
  const history = (await call("get_change_history", { change_id: made.data.changeId })).data;
  assert.equal(history.found, true);
  assert.equal(history.source, "audit log file");
  assert.ok(history.planned);
  assert.equal(history.approval.asked, true); assert.equal(history.approval.approvedBy, "owner@example.com"); assert.ok(history.approval.used);
  assert.equal(history.applied.tool, "accounts_deleted"); assert.equal(history.applied.result.deleted, 2);
  const steps = history.events.map((event) => event.step);
  for (const step of ["change_planned", "change_approval_requested", "change_approved", "change_approval_used", "accounts_deleted"]) assert.ok(steps.includes(step), step);
  assert.equal((await call("get_change_history", { change_id: "no-such-change" })).data.found, false);
});

test("a bad extension name is refused when it is planned: commas, run-together numbers, letters", async () => {
  const bad = ["7300,7301,7302", "73007302", "7500,7501,7502", "76017602", "20402045", "80008019", "90919100", "12 34", "ab12"];
  for (const name of bad) {
    const one = await call("plan_create_account", { domain: "one.example.com", type: "extensions", accounts: name, reason: "name guard" });
    assert.ok(one.bad, `${name} should be refused by plan_create_account`);
    const batch = await call("plan_account_batch", { domain: "one.example.com", reason: "name guard", operations: [{ action: "create", type: "extensions", accounts: name }] });
    if (!name.includes(",") && !/\s/.test(name) && /^\d+$/.test(name) && name.length <= 6) continue;
    if (name.includes(",")) { assert.equal(batch.bad, false, "a comma list is split into separate numbers in a batch"); continue; }
    assert.ok(batch.bad, `${name} should be refused by plan_account_batch`);
  }
  const refused = await call("plan_create_account", { domain: "one.example.com", type: "extensions", accounts: "73007302", reason: "name guard" });
  assert.match(refused.text, /1 to 6 digits/);
});

test("good extension numbers still plan: 2 digits, 3 digits, 6 digits and ranges", async () => {
  for (const name of ["35", "7450", "123456"]) {
    const one = await call("plan_create_account", { domain: "one.example.com", type: "extensions", accounts: name, reason: "name guard" });
    assert.equal(one.bad, false, `${name}: ${one.text}`);
  }
  const range = await call("plan_account_batch", { domain: "one.example.com", reason: "name guard", operations: [{ action: "create", type: "extensions", accounts: "7500-7502" }] });
  assert.equal(range.bad, false, range.text);
  assert.deepEqual(range.data.operations.map((op) => op.accounts), ["7500", "7501", "7502"]);
});

// --- One choice for everyday and sensitive changes: Ask me first, or Go ahead for a set time. ---
const everyday = async (number) => {
  const made = await call("plan_create_account", { domain: "one.example.com", type: "extensions", accounts: String(number), reason: "go ahead test" });
  return call("apply_vodia_change", { change_id: made.data.changeId, confirmation: made.data.confirmationRequired });
};

test("Go ahead needs proof, and only the three timers are allowed", async () => {
  await web("/go-ahead", { on: false });
  assert.equal((await web("/go-ahead", { on: true, minutes: 60 })).status, 428);
  assert.equal((await web("/go-ahead", { on: true, minutes: 7, proof: proof(PASSWORD) })).status, 422);
  assert.equal((await web("/go-ahead", { on: true, minutes: 15, proof: proof(PASSWORD) })).status, 422);
  for (const minutes of [60, 1440, 10080, null]) assert.equal((await web("/go-ahead", { on: true, minutes, proof: proof(PASSWORD) })).ok, true);
  await web("/go-ahead", { on: false });
});

test("Go ahead lets everyday changes run without a link, until its timer ends, then asking comes back", async () => {
  await web("/go-ahead", { on: false });
  assert.match((await everyday(7410)).text, /NOT DONE YET/);
  const on = await web("/go-ahead", { on: true, minutes: 60, proof: proof(PASSWORD) });
  assert.equal(on.ok, true); assert.equal(on.noAskChanges, true); assert.ok(on.noAskChangesUntil > Date.now() + 59 * 60_000);
  const done = await everyday(7411);
  assert.equal(done.bad, false, done.text); assert.match(done.text, /applied without asking/);
  assert.equal((await call("get_connector_info", {})).data.admin.approvals.everydayChanges.result, "runs now");
  // Pretend the hour has passed.
  sql(`UPDATE mcp_settings SET value='no@${Date.now() - 1000}' WHERE name='ask:changes'`);
  assert.equal((await (await fetch(base + "/setup-api/state", { headers: { cookie } })).json()).noAskChanges, false);
  assert.match((await everyday(7412)).text, /NOT DONE YET/);
  assert.equal((await call("get_connector_info", {})).data.admin.approvals.everydayChanges.result, "asks first");
});

test("Back to asking is instant and needs no proof", async () => {
  await web("/go-ahead", { on: true, minutes: null, proof: proof(PASSWORD) });
  assert.equal((await web("/go-ahead", { on: false })).ok, true);
  assert.match((await everyday(7413)).text, /NOT DONE YET/);
});

test("Go ahead never covers the dangerous switches", async () => {
  await flip("deletes", true); await web("/go-ahead", { on: true, minutes: 1440, proof: proof(PASSWORD) });
  assert.equal((await state("deletes")).noAsk, false);
  accounts.set("7420", { alias: ["7420"] });
  const made = await call("plan_delete_accounts", { domain: "one.example.com", accounts: "7420", reason: "go ahead must not cover deletes" });
  assert.match((await call("apply_delete_accounts", { change_id: made.data.changeId, confirmation: made.data.requiredConfirmation })).text, /NOT DONE YET/);
  assert.ok(!deletes.includes("7420"));
  for (const name of ["bigdeletes", "system"]) assert.equal((await state(name)).on, false);
  await web("/go-ahead", { on: false }); await web("/permissions", { name: "deletes", on: false });
});

test("Sensitive changes follow the choice only while their own switch is on, and with the same timer", async () => {
  await web("/go-ahead", { on: false }); await web("/permissions", { name: "sensitive", on: false });
  // Sensitive off: Go ahead does not turn it on.
  await web("/go-ahead", { on: true, minutes: 60, proof: proof(PASSWORD) });
  assert.equal((await state("sensitive")).on, false); assert.equal((await state("sensitive")).noAsk, false);
  await web("/go-ahead", { on: false });
  // Sensitive on: Go ahead covers it for the same time, and Back to asking removes it.
  assert.equal((await flip("sensitive", true)).ok, true); assert.equal((await state("sensitive")).noAsk, false);
  await web("/go-ahead", { on: true, minutes: 60, proof: proof(PASSWORD) });
  const going = await state("sensitive"); assert.equal(going.noAsk, true); assert.ok(going.noAskUntil > Date.now() + 59 * 60_000);
  // Both share one timer: when it ends, sensitive asks again.
  sql(`UPDATE mcp_settings SET value='{"on":true,"until":null,"noAsk":true,"noAskUntil":${Date.now() - 1000}}' WHERE name='perm:sensitive'`);
  sql(`UPDATE mcp_settings SET value='no@${Date.now() - 1000}' WHERE name='ask:changes'`);
  const ended = await state("sensitive"); assert.equal(ended.on, true); assert.equal(ended.noAsk, false);
  await web("/go-ahead", { on: true, minutes: 60, proof: proof(PASSWORD) });
  await web("/go-ahead", { on: false });
  assert.equal((await state("sensitive")).noAsk, false);
  await web("/permissions", { name: "sensitive", on: false });
});

test("Go ahead needs changes to be on, and the off switch beats it", async () => {
  await web("/go-ahead", { on: true, minutes: 60, proof: proof(PASSWORD) });
  await web("/changes", { on: false });
  assert.equal((await web("/go-ahead", { on: true, minutes: 60, proof: proof(PASSWORD) })).status, 409);
  assert.match((await everyday(7414)).text, /turned off/);
  await web("/changes", { on: true, proof: proof(PASSWORD) });
  assert.equal((await (await fetch(base + "/setup-api/state", { headers: { cookie } })).json()).noAskChanges, false);
});

test("one password turns on all three danger switches for one short time, and off is instant", async () => {
  const all = (body) => web("/permissions-all", body);
  assert.equal((await all({ on: true, minutes: 60 })).status, 428);
  assert.equal((await all({ on: true, minutes: 1440, proof: proof(PASSWORD) })).status, 422);
  assert.equal((await all({ on: true, proof: proof(PASSWORD) })).status, 422);
  await web("/permissions", { name: "bigdeletes", on: false }); await web("/permissions", { name: "system", on: false }); await web("/permissions", { name: "deletes", on: false });
  const sensitiveBefore = (await state("sensitive")).on;
  const done = await all({ on: true, minutes: 60, proof: proof(PASSWORD) });
  assert.equal(done.ok, true);
  for (const name of ["deletes", "bigdeletes", "system"]) { const one = await state(name); assert.equal(one.on, true, name); assert.ok(one.until > Date.now() + 59 * 60_000 && one.until < Date.now() + 61 * 60_000, name); assert.equal(one.noAsk, false, name); }
  assert.equal((await state("sensitive")).on, sensitiveBefore);
  assert.equal((await all({ on: false })).ok, true);
  for (const name of ["deletes", "bigdeletes", "system"]) assert.equal((await state(name)).on, false, name);
});

test("one password stops the asking on all three danger switches, and asking again is instant", async () => {
  const boxes = (body) => web("/no-ask-all", body);
  assert.equal((await boxes({ noAsk: true, minutes: 60, proof: proof(PASSWORD) })).status, 409);
  assert.equal((await web("/permissions-all", { on: true, minutes: 60, proof: proof(PASSWORD) })).ok, true);
  assert.equal((await boxes({ noAsk: true, minutes: 60 })).status, 428);
  assert.equal((await boxes({ noAsk: true, proof: proof(PASSWORD) })).status, 422);
  assert.equal((await boxes({ noAsk: true, minutes: 120, proof: proof(PASSWORD) })).ok, true);
  const until = (await state("deletes")).noAskUntil;
  assert.ok(until > Date.now() + 119 * 60_000 && until < Date.now() + 121 * 60_000);
  for (const name of ["deletes", "bigdeletes", "system"]) assert.equal((await state(name)).noAsk, true, name);
  assert.equal((await boxes({ noAsk: false })).ok, true);
  for (const name of ["deletes", "bigdeletes", "system"]) assert.equal((await state(name)).noAsk, false, name);
  assert.equal((await web("/permissions-all", { on: false })).ok, true);
});

test("email alert settings need proof, keep the password secret and validate input", async () => {
  const save = (body) => web("/email", body);
  const body = { host: "smtp.example.com", port: 587, security: "starttls", user: "me", password: "very-secret-pw", fromEmail: "alerts@example.com", to: ["a@example.com"], summaryHour: 17 };
  assert.equal((await save(body)).status, 428);
  assert.equal((await save({ ...body, to: ["nope"], proof: proof(PASSWORD) })).status, 422);
  const done = await save({ ...body, proof: proof(PASSWORD) });
  assert.equal(done.ok, true);
  const read = await web("/email");
  assert.equal(read.email.hasPassword, true);
  assert.equal(read.email.summaryHour, 17);
  assert.ok(!JSON.stringify(read).includes("very-secret-pw"));
  assert.equal(read.email.alerts.summary, true);
  assert.equal(read.email.alerts.timer, false);
});

test("the connections page opens from the setup page for 15 minutes, only with proof", async () => {
  assert.equal((await web("/connections/unlock", {})).status, 428);
  assert.equal(unlocks.length, 0);
  const done = await web("/connections/unlock", { proof: proof(PASSWORD) });
  assert.equal(done.ok, true);
  assert.match(done.cookie, /vodia_admin_connections=abc/);
  assert.deepEqual(unlocks.at(-1), { key: "the-key", minutes: 15 });
});

test("forgot password answers the same for known and unknown emails, and limits tries", async () => {
  const known = await web("/forgot", { email: "owner@example.com" }), unknown = await web("/forgot", { email: "nobody@example.com" });
  assert.equal(known.status ?? 200, unknown.status ?? 200);
  assert.deepEqual({ ok: known.ok, minutes: known.minutes }, { ok: unknown.ok, minutes: unknown.minutes });
  assert.equal(known.minutes, 15);
  assert.equal((await web("/forgot", { email: "bad" })).ok, true);
  let last;
  for (let n = 0; n < 6; n++) last = await web("/forgot", { email: "nobody@example.com" });
  assert.equal(last.status, 429);
});

test("history lists changes and settings, leaves reads out, and can be searched", async () => {
  const stamp = new Date().toISOString();
  appendFileSync(join(dir, "audit.jsonl"), [
    { timestamp: stamp, mode: "write", tool: "change_applied_from_page", details: { actor: "user:abc", title: "Add phone 001122334455", where: "demo1.example.com", failed: false } },
    { timestamp: stamp, mode: "write", tool: "change_applied_from_page", details: { actor: "user:abc", title: "Edit trunk", where: "demo2.example.com", failed: true } },
    { timestamp: stamp, mode: "read", tool: "list_extensions", details: { domain: "demo1.example.com" } },
    { timestamp: "2020-01-01T00:00:00.000Z", mode: "write", tool: "change_applied_from_page", details: { title: "Too old" } },
  ].map((event) => JSON.stringify(event) + "\n").join(""));
  const all = await web("/history?group=changes&days=30");
  assert.equal(all.enabled, true);
  const titles = all.items.map((item) => item.detail).join("|");
  assert.match(titles, /Add phone 001122334455/);
  assert.ok(!/list extensions/i.test(all.items.map((item) => item.what).join("|")));
  assert.ok(!/Too old/.test(titles));
  assert.equal(all.items.find((item) => /Edit trunk/.test(item.detail)).failed, true);
  const found = await web("/history?group=changes&days=30&find=demo2");
  assert.equal(found.items.length, 1);
});

test("history rows say who approved, who asked and which PBX user made the change", async () => {
  const at = new Date().toISOString(), id = "hist-who-1";
  appendFileSync(join(dir, "audit.jsonl"), [
    { timestamp: at, mode: "plan", tool: "change_approval_requested", details: { actor: "chatgpt-app", change_id: id, request_id: "r1", title: "Rename extension 2012", where: "demo1.example.com" } },
    { timestamp: at, mode: "read", tool: "change_approved", details: { actor: "user:abc", person: "x", change_id: id, request_id: "r1", requested_by: "chatgpt-app" } },
    { timestamp: at, mode: "write", tool: "change_applied_from_page", details: { actor: "user:abc", change_id: id, request_id: "r1", title: "Rename extension 2012", where: "demo1.example.com", requested_by: "chatgpt-app", pbx_user: "mcp", failed: false } },
    { timestamp: at, mode: "write", tool: "vodia_change_applied", details: { change_id: id } },
  ].map((event) => JSON.stringify(event) + "\n").join(""));
  const rows = (await web("/history?group=changes&days=1&find=hist-who-1")).items;
  assert.equal(rows.length, 1);
  assert.equal(rows[0].pbxUser, "mcp");
  assert.equal(rows[0].askedBy, "chatgpt-app");
  assert.ok(rows[0].approvedBy);
  assert.equal((await web("/history?group=changes&days=1&find=mcp")).items.length >= 1, true);
});

test("the setup page and /health say which build is running", async () => {
  const me = await web("/state");
  assert.match(me.version, /^\d+\.\d+\.\d+$/);
  assert.equal(typeof me.build, "string");
  const health = await (await fetch(base + "/health")).json();
  assert.equal(health.version, me.version);
  assert.equal(typeof health.build, "string");
});

// --- Sensitive settings turned on after "Go ahead" still go ahead, and one button does it all. ---
test("Sensitive settings turned on while Go ahead is on do not ask again", async () => {
  await flip("sensitive", false); await web("/go-ahead", { on: false });
  await web("/go-ahead", { on: true, minutes: 60, proof: proof(PASSWORD) });
  assert.equal((await state("sensitive")).noAsk, false, "off switches never go ahead");
  await flip("sensitive", true);
  assert.equal((await state("sensitive")).noAsk, true, "turning sensitive on later follows Go ahead");
  await web("/go-ahead", { on: false });
  assert.equal((await state("sensitive")).noAsk, false, "back to asking covers sensitive too");
  await flip("sensitive", false);
});

test("Let AI work freely covers every switch with no links, and stop asks again", async () => {
  await flip("sensitive", false); await web("/go-ahead", { on: false });
  assert.equal((await web("/work-freely", { on: true, minutes: 60 })).status, 428, "needs proof");
  assert.equal((await web("/work-freely", { on: true, minutes: 7, proof: proof(PASSWORD) })).status, 422);
  const on = await web("/work-freely", { on: true, minutes: 60, proof: proof(PASSWORD) });
  assert.equal(on.ok, true); assert.equal(on.noAskChanges, true); assert.equal(on.freeMode.on, true);
  const sensitive = await state("sensitive");
  assert.equal(sensitive.on, true); assert.equal(sensitive.noAsk, true); assert.ok(sensitive.until > Date.now() + 59 * 60_000);
  for (const name of ["deletes", "bigdeletes", "system"]) { const one = await state(name); assert.equal(one.on, true, `${name} is on`); assert.equal(one.noAsk, true, `${name} runs without a link`); }
  const done = await everyday(7430);
  assert.match(done.text, /applied without asking/);
  const off = await web("/work-freely", { on: false });
  assert.equal(off.ok, true); assert.equal(off.noAskChanges, false); assert.equal(off.freeMode.on, false);
  assert.equal((await state("sensitive")).noAsk, false);
  assert.equal((await state("bigdeletes")).on, false, "switches free mode turned on go off again");
  assert.match((await everyday(7431)).text, /NOT DONE YET/);
});
