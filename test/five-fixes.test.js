// Against the real server: the certificate check reads the list and leaks no key, a whole-PBX snapshot is
// never empty, the searches agree with each other, and system settings show old and new before approval.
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
const dir = mkdtempSync(join(tmpdir(), "vodia-five-")), port = 41100 + (process.pid % 900), base = `http://127.0.0.1:${port}`;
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

test("the certificate check runs, compares the keys, and no key or PEM comes back or is logged", async () => {
  const seen = await call("check_certificates", { live: false });
  assert.equal(seen.bad, false, seen.text);
  assert.deepEqual(seen.data.checks.map((c) => c.host).sort(), ["one.example.com", "two.example.com"]);
  assert.match(seen.text, /2 names checked/);
  assert.doesNotMatch(seen.text, /no certificate on the PBX/);
  assert.ok(seen.data.checks.every((c) => c.cert?.commonName === "*.example.com" && c.cert.keyMatchesCert === true));
  assert.equal(seen.data.certificateList.withCertificateText, 2);
  assert.doesNotMatch(seen.all, /BEGIN|PRIVATE KEY/);
  assert.doesNotMatch(auditLog(), /BEGIN|PRIVATE KEY/);
});

test("the general readers still refuse the certificate list, and both catalogs say so", async () => {
  for (const tool of ["read_vodia_api", "read_vodia_resource"]) {
    const refused = await call(tool, { operation_id: "get_rest_system_certs" });
    assert.ok(refused.bad, tool); assert.doesNotMatch(refused.all, /BEGIN/);
  }
  const wide = (await call("find_api_capabilities", { query: "system certs", method: "GET", include_blocked: true })).data[0];
  assert.equal(wide.operationId, "get_rest_system_certs"); assert.equal(wide.callable, false); assert.equal(wide.policy.allowed, false);
  assert.deepEqual((await call("find_api_capabilities", { query: "system certs", method: "GET" })).data, []);
  assert.equal((await call("inspect_vodia_operation", { operation_id: "get_rest_system_certs" })).data.policy.allowed, false);
});

test("system settings and tenant settings are found first, in every search", async () => {
  for (const query of ["system settings", "system config", "system configuration"]) assert.equal((await call("find_read_capabilities", { query })).data[0].operationId, "get_rest_system_config", query);
  assert.equal((await call("find_api_capabilities", { query: "system settings" })).data[0].path, "/rest/system/config");
  assert.ok((await call("find_read_capabilities", { query: "tenant settings" })).data.slice(0, 3).some((op) => op.operationId === "get_rest_domain_domain_settings"));
  assert.equal((await call("find_setting_field", { query: "system settings" })).data.settingsPage.howToChange, "plan_update_system_settings");
});

test("a whole-PBX snapshot holds every tenant, and an empty one is an error", async () => {
  const taken = await call("take_snapshot", { scope: "pbx" });
  assert.equal(taken.bad, false, taken.text);
  assert.equal(taken.data.count, 3); assert.deepEqual(taken.data.tenants.map((t) => t.tenant), ["one.example.com", "two.example.com"]);
  assert.doesNotMatch(taken.all, /sip-secret/);
  const before = (await call("list_snapshots", {})).data.mcpSnapshots.length, real = domains;
  domains = {};
  const empty = await call("take_snapshot", { scope: "pbx" });
  assert.ok(empty.bad); assert.match(empty.text, /No snapshot was taken/);
  domains = real; usersFail = true;
  const unread = await call("take_snapshot", { scope: "pbx" });
  assert.ok(unread.bad); assert.match(unread.text, /Could not read the account list/);
  usersFail = false;
  assert.equal((await call("list_snapshots", {})).data.mcpSnapshots.length, before);
  await assert.rejects(takeSnapshot({ callOperation: async () => ({ data: [] }), tenants: ["one.example.com"], trigger: "test" }), /would be empty/);
});

test("the search across tenants reads the numbered list too", async () => {
  assert.deepEqual(tenantNamesOf({ 1: { name: "a.example.com" }, 2: { domain: "b.example.com" } }), ["a.example.com", "b.example.com"]);
  assert.deepEqual(tenantNamesOf([{ domain: "a.example.com" }]), ["a.example.com"]);
  const seen = await call("find_extension_across_tenants", { extension: "100" });
  assert.equal(seen.bad, false, seen.text); assert.match(seen.text, /Checked 2 tenants/);
  assert.match(seen.text, /REPORT FOR THE ADMINISTRATOR/); // drawn as a card in apps that can
});

test("system settings are refused while the switch is off", async () => {
  const made = await call("plan_update_system_settings", { changes: { log_keep: "4" }, reason: "test" });
  assert.ok(made.bad); assert.match(made.text, /System-wide changes/); assert.equal(saves.length, 0);
});

test("a system setting shows old and new, is approved, saved and read back", async () => {
  assert.equal((await web("/permissions", { name: "system", on: true, proof: proof(PASSWORD) })).ok, true);
  const typo = await call("plan_update_system_settings", { changes: { log_kep: "4" }, reason: "test" });
  assert.ok(typo.bad); assert.match(typo.text, /did you mean log_keep/);
  const made = await call("plan_update_system_settings", { changes: { log_keep: 4, sys_name: "Vodia" }, reason: "keep one more log file" });
  assert.equal(made.bad, false, made.text);
  assert.deepEqual(made.data.changes, [{ field: "log_keep", before: "3", after: "4" }]);
  assert.match(made.text, /every tenant/); assert.match(made.text, /already set that way: sys_name/);
  const input = { change_id: made.data.changeId, confirmation: made.data.confirmationRequired };
  assert.match((await call("apply_vodia_change", input)).text, /NOT DONE YET/); assert.equal(saves.length, 0);
  const [item] = await waiting();
  assert.ok(item.view.rows.some((row) => row.name === "log_keep" && row.before === "3" && row.after === "4"), JSON.stringify(item.view.rows));
  assert.ok(item.view.rows.some((row) => /Every tenant/.test(row.after)));
  assert.equal((await approve(item)).ok, true);
  const done = await call("apply_vodia_change", input);
  assert.equal(done.bad, false, done.text); assert.match(done.text, /checked afterwards and kept/);
  assert.deepEqual(saves, [{ log_keep: "4" }]);
  assert.deepEqual(done.data.verification.data, { log_keep: "4" });
});

test("a password in the system settings is saved but never shown", async () => {
  const made = await call("plan_update_system_settings", { changes: { email_pass: "Hunter-Two-99" }, reason: "new mail password" });
  assert.equal(made.bad, false, made.text); assert.match(made.text, /new value, hidden/);
  const input = { change_id: made.data.changeId, confirmation: made.data.confirmationRequired };
  await call("apply_vodia_change", input);
  const [item] = await waiting();
  assert.doesNotMatch(JSON.stringify(item), /Hunter/);
  await approve(item);
  const done = await call("apply_vodia_change", input);
  assert.equal(done.bad, false, done.text); assert.deepEqual(saves.at(-1), { email_pass: "Hunter-Two-99" });
  assert.match(done.text, /Could not check: email_pass/); assert.doesNotMatch(done.text, /did not take/);
  for (const text of [made.all, done.all, auditLog()]) assert.doesNotMatch(text, /Hunter/);
});

test("system values are checked before a plan is made", () => {
  assert.deepEqual(systemSettingsChange(config, { log_sip_dialog: "on" }).body, { log_sip_dialog: "true" });
  assert.throws(() => systemSettingsChange(config, { log_sip_dialog: "maybe" }), /true or false/);
  assert.throws(() => systemSettingsChange(config, { version: "71" }), /cannot be changed/);
  assert.throws(() => systemSettingsChange(config, { sys_name: "Vodia" }), /Nothing to change/);
  assert.throws(() => systemSettingsChange(config, { email_pass: "[REDACTED]" }), /hidden value/);
  assert.match(systemSettingsChange(config, { ip_https_port: "8443" }).warnings[0], /cut off/);
  assert.equal(systemSettingsChange(config, { session_timeout: "7200" }).rows[0].before, "3600");
});
