// Attacks the real server: a stand-in PBX counts every write, and nothing may reach it without a person.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { proof, signInWithCode } from "./second-factor-helper.js";
import { join } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "vodia-approve-")), port = 11000 + (process.pid % 900), base = `http://127.0.0.1:${port}`;
const PASSWORD = "a long password", writes = [];
const CAPTURE = Buffer.concat([Buffer.from("d4c3b2a1", "hex"), Buffer.alloc(200_000, 5)]);
const CALLS = [{ id: 7, call_id: "abc@app", from: "\"Ana\" <sip:2017@one.example.com>", to: "<sip:+15551234567@one.example.com>", start: "1797415660.3", connect: "1797415660.4", end: "1797415675.9", pcap: true }, { id: 8, call_id: "def@app", from: "x", to: "y", start: "1", connect: "", end: "2", pcap: false }];
let settings = { name: "one.example.com", timeout: "30", cfna: "" };
const tenants = new Map([["one.example.com", { country_code: "1", display: "one" }]]);
const pbx = createServer((req, res) => {
  let data = ""; req.on("data", (part) => { data += part; }); req.on("end", () => {
    if (req.method !== "GET") { writes.push({ method: req.method, url: req.url, body: data }); try { settings = { ...settings, ...JSON.parse(data) }; } catch {} }
    const at = new URL(req.url, "http://pbx"), id = at.searchParams.get("id");
    if (at.pathname === "/rest/system/pcap") { if (id !== "7") { res.setHeader("content-type", "text/html"); return res.end("<html>no such file</html>"); } return res.end(CAPTURE); }
    if (/\/cdr$/.test(at.pathname)) { res.setHeader("content-type", "application/json"); return res.end(JSON.stringify(["7", "8"].includes(id) ? [CALLS.find((call) => String(call.id) === id)] : [])); }
    if (/\/cdrs$/.test(at.pathname)) { res.setHeader("content-type", "application/json"); return res.end(JSON.stringify(at.searchParams.get("page") === "1" ? CALLS : [])); }
    // Tenants: a small stand-in for the PBX tenant list, tenant config and tenant info.
    if (at.pathname === "/rest/system/domains") {
      if (req.method === "POST") for (const name of JSON.parse(data || "[]")) tenants.set(name, { country_code: "", display: "" });
      res.setHeader("content-type", "application/json");
      return res.end(JSON.stringify(Object.fromEntries([...tenants.keys()].map((name, i) => [i + 1, { name }]))));
    }
    const tenantConfig = /^\/rest\/domain\/([^/]+)\/config$/.exec(at.pathname);
    if (tenantConfig && tenants.has(decodeURIComponent(tenantConfig[1]))) {
      const name = decodeURIComponent(tenantConfig[1]);
      if (req.method === "POST") tenants.set(name, { ...tenants.get(name), ...JSON.parse(data) });
      res.setHeader("content-type", "application/json");
      return res.end(JSON.stringify({ primary: name, ...tenants.get(name) }));
    }
    if (at.pathname === "/rest/system/domaininfo") {
      const names = [...tenants.keys()], id = at.searchParams.get("id");
      res.setHeader("content-type", "application/json");
      return res.end(JSON.stringify(id ? { id, country: tenants.get(names[Number(id) - 1])?.country_code } : names.map((name, i) => ({ id: i + 1, name }))));
    }
    // 7999 stands for an account the PBX said it made but does not have.
    if (req.method === "GET" && /\/user_settings\/7999$/.test(at.pathname)) { res.statusCode = 404; return res.end(""); }
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify(req.url.includes("/settings") ? settings : req.url.endsWith("/domains") ? { 1: { name: "one.example.com" } } : {}));
  });
});
let env, server, admin, viewer, cookie, csrf;
const cli = (...args) => execFileSync(process.execPath, ["auth-cli.js", ...args], { env: { ...env, VODIA_BOOTSTRAP_PASSWORD: PASSWORD }, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
const web = async (path, body, more = {}) => { const reply = await fetch(base + "/setup-api" + path, { method: body ? "POST" : "GET", headers: { "content-type": "application/json", origin: base, cookie: cookie || "", "x-setup-csrf": csrf || "", ...more }, ...(body ? { body: JSON.stringify(body) } : {}) }); return { status: reply.status, cookie: reply.headers.get("set-cookie"), ...(await reply.json()) }; };
async function rpc(path, token, method, params) {
  const reply = await fetch(base + path, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${token}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  const raw = await reply.text(), line = raw.startsWith("{") ? raw : raw.split("\n").find((item) => item.startsWith("data: ")).slice(6);
  return JSON.parse(line).result;
}
const call = async (name, args, token = admin) => { const result = await rpc("/mcp-admin", token, "tools/call", { name, arguments: args }); return { bad: Boolean(result.isError), text: result.content.map((item) => item.text).join("\n"), data: result.structuredContent }; };
const plan = async (changes = { timeout: "45" }) => { const made = await call("plan_update_tenant_settings", { domain: "one.example.com", changes, reason: "The person asked" }); const found = JSON.stringify(made.data); return { change_id: /"changeId":"([^"]+)"/.exec(found)[1], confirmation: JSON.parse(`"${/"(?:confirmationRequired|requiredConfirmation)":"((?:[^"\\]|\\.)*)"/.exec(found)[1]}"`) }; };
const waiting = async () => (await web("/approvals")).waiting;
const approve = (item, given = proof(PASSWORD)) => web("/approvals/decide", { id: item.id, seal: item.seal, yes: true, proof: given });

test.before(async () => {
  await new Promise((done) => pbx.listen(0, "127.0.0.1", done));
  env = { PATH: process.env.PATH, PUBLIC_BASE_URL: base, PORT: String(port), DB_PATH: join(dir, "auth.db"), SESSION_SECRET: "x".repeat(40), ADMIN_TOKEN: "admin-token", MCP_BEARER_TOKEN: "local-token", VODIA_ENABLE_ELEVATED_WRITES: "true", VODIA_ADMIN_PROFILE: "operator",
    VODIA_URL: `http://127.0.0.1:${pbx.address().port}`, VODIA_USER: "u", VODIA_PASS: "p",
    VODIA_PROVIDER_CONNECTION_STORE: join(dir, "p.enc"), VODIA_PROVIDER_CONNECTION_KEY_FILE: join(dir, "p.key"), VODIA_LEARNING_STORE: join(dir, "l.json"), VODIA_MSP_AUTHZ_DB: join(dir, "m.db") };
  server = spawn(process.execPath, ["http.js"], { env, stdio: "ignore" });
  for (let i = 0; ; i++) { try { if ((await fetch(`${base}/health`)).ok) break; } catch {} if (i > 100) throw new Error("server did not start"); await new Promise((done) => setTimeout(done, 100)); }
  const token = (id, scopes) => /"(?:token|pat|value)":\s*"([^"]+)"/.exec(cli("create-pat", "--user-id", id, "--name", "t", "--scopes", scopes))[1];
  admin = token(JSON.parse(cli("create-admin", "--email", "owner@example.com", "--name", "Owner")).id, "mcp:read,mcp:admin");
  viewer = token(JSON.parse(cli("create-user", "--email", "viewer@example.com", "--name", "Viewer", "--role", "viewer")).id, "mcp:read");
  const signedIn = await signInWithCode(web, { email: "owner@example.com", password: PASSWORD });
  cookie = signedIn.cookie.split(";")[0]; csrf = signedIn.csrf;
});
test.after(() => { server.kill(); pbx.close(); rmSync(dir, { recursive: true, force: true }); });

test("a new server starts with changes off, and only proof turns them on", async () => {
  const change = await plan(), tried = await call("apply_vodia_change", change);
  assert.ok(tried.bad); assert.match(tried.text, /turned off/);
  assert.equal((await web("/changes", { on: true })).status, 428);
  assert.equal((await web("/changes", { on: true, proof: { password: "wrong wrong wrong" } })).status, 403);
  assert.equal((await web("/approvals")).changes, false);
  assert.equal((await web("/changes", { on: true, proof: proof(PASSWORD) })).changes, true);
  assert.equal(writes.length, 0);
});
test("an AI with the right confirmation still cannot change anything", async () => {
  const change = await plan(), tried = await call("apply_vodia_change", change);
  assert.ok(tried.bad); assert.match(tried.text, /NOT DONE YET/); assert.match(tried.text, /\/approve#/);
  assert.equal(writes.length, 0);
  const [item] = await waiting();
  assert.equal(item.view.where, "one.example.com");
  assert.deepEqual(item.view.rows.map(({ name, before, after }) => [name, before, after]), [["timeout", "30", "45"]]);
  // Signed in, but without a passkey or password: a click alone is refused.
  assert.equal((await web("/approvals/decide", { id: item.id, seal: item.seal, yes: true })).status, 428);
  assert.equal((await web("/approvals/decide", { id: item.id, seal: "other", yes: true, proof: proof(PASSWORD) })).status, 409);
  assert.equal((await web("/approvals/decide", { id: item.id, seal: item.seal, yes: true, proof: proof(PASSWORD) }, { origin: "https://evil.example" })).status, 403);
  assert.equal((await web("/approvals/decide", { id: item.id, seal: item.seal, yes: true, proof: proof(PASSWORD) }, { "x-setup-csrf": "no" })).status, 403);
  assert.equal(writes.length, 0);
  const answer = await approve(item);
  assert.equal(answer.ok, true); assert.equal(answer.applying, true);
  // Approving applies it right there, on the page: nobody has to go back to the AI app.
  for (let tries = 0; tries < 40 && writes.length < 1; tries++) await new Promise((done) => setTimeout(done, 100));
  assert.equal(writes.length, 1); assert.match(writes[0].body, /45/);
  // Approving one change does not allow another.
  const other = await call("apply_vodia_change", await plan({ timeout: "99" }));
  assert.match(other.text, /NOT DONE YET/); assert.equal(writes.length, 1);
  // The AI app asks again and just reads the result. It is not applied a second time.
  const done = await call("apply_vodia_change", change);
  assert.equal(done.bad, false, done.text); assert.equal(writes.length, 1); assert.match(done.text, /Approved Vodia change applied/);
  // The result is given once, and it works once.
  assert.ok((await call("apply_vodia_change", change)).bad); assert.equal(writes.length, 1);
});
test("a denied change stays denied", async () => {
  const change = await plan({ timeout: "60" }); await call("apply_vodia_change", change);
  const item = (await waiting()).find((one) => one.view.rows[0].after === "60");
  assert.equal((await web("/approvals/decide", { id: item.id, seal: item.seal, yes: false })).ok, true);
  assert.match((await call("apply_vodia_change", change)).text, /said no/); assert.equal(writes.length, 1);
});
test("turning changes off stops an approved change", async () => {
  const change = await plan({ timeout: "61" }); await call("apply_vodia_change", change);
  const item = (await waiting()).find((one) => one.view.rows[0].after === "61");
  assert.equal(cli("changes", "off"), "off");
  // Turned off before the person clicked: the click cannot apply anything.
  assert.notEqual((await approve(item)).ok, true);
  assert.match((await call("apply_vodia_change", change)).text, /turned off/);
  assert.equal(cli("changes", "on"), "on");
  assert.match((await call("apply_vodia_change", change)).text, /NOT DONE YET/); assert.equal(writes.length, 1);
});
test("a repeated call waits for the person, then runs once", async () => {
  const change = await plan({ timeout: "62" }); await call("apply_vodia_change", change);
  const both = [call("apply_vodia_change", change), call("apply_vodia_change", change)];
  await new Promise((done) => setTimeout(done, 700)); assert.equal(writes.length, 1);
  await approve((await waiting()).find((one) => one.view.rows[0].after === "62"));
  const answers = await Promise.all(both);
  assert.equal(answers.filter((one) => !one.bad).length, 1); assert.equal(writes.length, 2);
});
test("call forwarding is marked, and hidden characters are removed", async () => {
  await call("apply_vodia_change", await plan({ cfna: "+1900‮5551234" }));
  const item = (await waiting()).find((one) => one.view.rows[0].name === "cfna");
  assert.equal(item.view.careful, true); assert.equal(item.view.rows[0].after, "+1900 5551234");
});
test("a batch shows every value, and one too big to check is refused", async () => {
  for (const item of await waiting()) await web("/approvals/decide", { id: item.id, seal: item.seal, yes: false });
  const batch = async (operations) => { const id = /account-batch-[0-9a-f-]+/.exec(JSON.stringify(await call("plan_account_batch", { domain: "one.example.com", reason: "add people", operations })))[0]; return call("apply_account_batch", { change_id: id, confirmation: `APPLY ACCOUNT BATCH ${id} ON one.example.com` }); };
  await batch([{ action: "create", type: "extensions", accounts: "2050" }, { action: "update", account: "2051", changes: { cfa: "+19005551234", display: "Ana", expires: "never" } }]);
  const { view } = (await waiting())[0], row = view.rows.find((one) => one.name.endsWith("cfa"));
  assert.equal(row.after, "+19005551234"); assert.ok(view.rows.some((one) => one.after === "never")); assert.equal(row.careful, true); assert.equal(view.careful, true);
  assert.match((await batch([{ action: "update", account: "2051", changes: { display: "x".repeat(5000), cfa: "+19005551234" } }])).text, /too big/);
});
test("an approved batch reaches the PBX, and only after a person approves it", async () => {
  for (const item of await waiting()) await web("/approvals/decide", { id: item.id, seal: item.seal, yes: false });
  const before = writes.length;
  const made = await call("plan_account_batch", { domain: "one.example.com", reason: "add Salem", operations: [{ action: "create", type: "extensions", accounts: "7000,7999" }, { action: "update", account: "7000", changes: { first_name: "Salem", display_name: "New Hampshire" } }] });
  const found = JSON.stringify(made.data), change = { change_id: /account-batch-[0-9a-f-]+/.exec(found)[0], confirmation: JSON.parse(`"${/"requiredConfirmation":"((?:[^"\\]|\\.)*)"/.exec(found)[1]}"`) };
  assert.match((await call("apply_account_batch", change)).text, /NOT DONE YET/); assert.equal(writes.length, before);
  await approve((await waiting())[0]);
  const done = await call("apply_account_batch", change);
  assert.equal(done.bad, false, done.text); assert.doesNotMatch(done.text, /Unknown Vodia read operation/);
  assert.equal(writes.length, before + 3);
  assert.match(writes[before].url, /\/rest\/domain\/one\.example\.com\/addacc$/); assert.match(writes[before].body, /"account_ext":"7000"/); assert.match(writes[before + 1].body, /"account_ext":"7999"/);
  // Each new account is read back: 7000 is there, 7999 is reported as missing.
  assert.deepEqual(done.data.data.notFoundAfterCreate, ["7999"]);
  assert.deepEqual(done.data.data.results.slice(0, 2).map((row) => row.verification.accounts.map((r) => [r.account, r.exists])), [[["7000", true]], [["7999", false]]]);
  assert.match(writes[before + 2].body, /Salem/);
  assert.ok((await call("apply_account_batch", change)).bad); assert.equal(writes.length, before + 3);
});
test("a single account create is read back after it is applied", async () => {
  for (const item of await waiting()) await web("/approvals/decide", { id: item.id, seal: item.seal, yes: false });
  const made = await call("plan_create_account", { domain: "one.example.com", type: "acds", accounts: "7103", reason: "test queue" });
  assert.equal(made.bad, false, made.text); assert.match(JSON.stringify(made.data), /read back after the create/);
  const found = JSON.stringify(made.data), change = { change_id: /"changeId":"([^"]+)"/.exec(found)[1], confirmation: JSON.parse(`"${/"confirmationRequired":"((?:[^"\\]|\\.)*)"/.exec(found)[1]}"`) };
  await call("apply_vodia_change", change); await approve((await waiting())[0]);
  const done = await call("apply_vodia_change", change);
  assert.equal(done.bad, false, done.text);
  const verification = done.data.data.verification;
  assert.equal(verification.available, true); assert.equal(verification.allPresent, true); assert.deepEqual(verification.accounts.map((row) => row.account), ["7103"]);
});
test("a tenant can be created without DNS, after a person approves it", async () => {
  for (const item of await waiting()) await web("/approvals/decide", { id: item.id, seal: item.seal, yes: false });
  // No DNS provider is set up here, so the choices must still offer creating it without DNS.
  const choices = await call("get_tenant_dns_provider_choices", { tenant: "window.vodia-test.net" });
  assert.equal(choices.bad, false, choices.text);
  assert.equal(choices.data.data.noProvider, true); assert.equal(choices.data.data.withoutDns.id, "none"); assert.match(choices.data.data.question, /without DNS/);
  // The default (Vodia DNS) still refuses, and says to ask about no DNS.
  assert.match((await call("plan_create_tenant", { tenant: "window.vodia-test.net", country_code: "1" })).text, /without DNS/);
  const made = await call("plan_create_tenant", { tenant: "window.vodia-test.net", country_code: "1", dns: "none", reason: "test tenant" });
  assert.equal(made.bad, false, made.text);
  const plan = made.data.data;
  assert.equal(plan.dns, "none"); assert.match(plan.requiredConfirmation, / WITHOUT DNS$/);
  const change = { change_id: plan.changeId, confirmation: plan.requiredConfirmation };
  assert.match((await call("apply_tenant_change", change)).text, /NOT DONE YET/); assert.equal(tenants.has("window.vodia-test.net"), false);
  await approve((await waiting())[0]);
  const done = await call("apply_tenant_change", change);
  assert.equal(done.bad, false, done.text);
  assert.equal(tenants.has("window.vodia-test.net"), true); assert.equal(tenants.get("window.vodia-test.net").country_code, "1"); assert.equal(tenants.get("window.vodia-test.net").display, "window");
  assert.equal(done.data.data.publicDnsVerified, false); assert.equal(done.data.data.dns, "none");
  tenants.delete("window.vodia-test.net");
});
test("deleting several accounts is refused while the delete switch is off", async () => {
  const made = await call("plan_delete_accounts", { domain: "one.example.com", accounts: "2046-2050", reason: "remove bad import" });
  assert.ok(made.bad); assert.match(made.text, /VODIA_ENABLE_DESTRUCTIVE|VODIA_ADMIN_PROFILE=full/);
  assert.ok(!writes.some((one) => one.method === "DELETE"));
});
test("a batch with a hidden value is refused when it is planned", async () => {
  const made = await call("plan_account_batch", { domain: "one.example.com", reason: "set a password", operations: [{ action: "update", account: "7000", changes: { password: "[REDACTED]" } }] });
  assert.ok(made.bad); assert.match(made.text, /hidden value/);
});
test("a passkey approves one change only, and a made-up passkey cannot be added", async () => {
  assert.equal((await web("/passkeys/options", {})).status, 428);
  const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" }), id = Buffer.from("key-one-key-one-"), hash = (data) => createHash("sha256").update(data).digest();
  const b64 = (data) => Buffer.from(data).toString("base64url"); let counter = 1;
  const head = (flags) => { const count = Buffer.alloc(4); count.writeUInt32BE(counter++); return Buffer.concat([hash("127.0.0.1"), Buffer.from([flags]), count]); };
  const client = (type, challenge) => Buffer.from(JSON.stringify({ type, challenge, origin: base }));
  const start = await web("/passkeys/options", { proof: proof(PASSWORD) });
  const added = await web("/passkeys", { id: b64(id), name: "test", clientData: b64(client("webauthn.create", start.challenge)), authData: b64(Buffer.concat([head(0x45), Buffer.alloc(16), Buffer.from([0, id.length]), id])), publicKey: b64(pair.publicKey.export({ format: "der", type: "spki" })), alg: -7 });
  assert.equal(added.ok, true, added.error);
  const use = async (purpose) => { const { challenge } = await web("/confirm/options", { purpose }); const raw = client("webauthn.get", challenge), data = head(5); return { passkey: { id: b64(id), clientData: b64(raw), authData: b64(data), signature: b64(sign("sha256", Buffer.concat([data, hash(raw)]), pair.privateKey)) } }; };
  for (const item of await waiting()) await web("/approvals/decide", { id: item.id, seal: item.seal, yes: false });
  const change = await plan({ timeout: "63" }); await call("apply_vodia_change", change);
  const [item] = await waiting();
  assert.equal((await approve(item, await use("changes-on"))).status, 400);
  const given = await use(`approve:${item.id}:${item.seal}`);
  assert.equal((await approve(item, given)).ok, true);
  assert.equal((await call("apply_vodia_change", change)).bad, false);
  await call("apply_vodia_change", await plan({ timeout: "64" }));
  assert.equal((await approve((await waiting())[0], given)).status, 400);
});
test("inviting people and password links need proof too", async () => {
  assert.equal((await web("/invites", { email: "x@example.com", role: "admin" })).status, 428);
  const { people } = await web("/state"), other = people.find((one) => !one.you);
  assert.equal((await web(`/people/${other.id}/password-link`, {})).status, 428);
  assert.equal((await web(`/people/${other.id}/access`, { access: "admin" })).status, 428);
  assert.equal((await web("/sso/settings", { provider: "google", off: true })).status, 428);
});
test("an administrator can download a call's capture, whole, and nobody else can", async () => {
  const list = await web("/calls?domain=one.example.com");
  assert.deepEqual(list.calls.filter((call) => call.pcap).map((call) => call.id), ["7"]); assert.deepEqual(list.domains, ["one.example.com"]);
  const get = (query, who = cookie) => fetch(`${base}/setup-api/captures/file?${query}`, { headers: { cookie: who } });
  const good = await get("domain=one.example.com&call=7"), file = Buffer.from(await good.arrayBuffer());
  assert.equal(good.status, 200); assert.ok(file.equals(CAPTURE)); assert.match(good.headers.get("content-disposition"), /attachment; filename="call-7\.pcap"/);
  assert.equal((await get("domain=one.example.com&call=abc%40app")).status, 200);
  for (const query of ["domain=one.example.com&call=8", "domain=one.example.com&call=999", "domain=other.example.com&call=7"]) assert.equal((await get(query)).status, 404, query);
  assert.equal((await get("domain=one.example.com&call=7", "")).status, 401);
  const low = await signInWithCode(web, { email: "viewer@example.com", password: PASSWORD }, { cookie: "" });
  assert.equal((await get("domain=one.example.com&call=7", low.cookie.split(";")[0])).status, 403);
  assert.equal((await call("get_call_pcap_link", { domain: "one.example.com", call_id: "7" })).data.data.link, `${base}/pcap?domain=one.example.com&call=7`);
});
test("people who can only look things up get no changing tools", async () => {
  const { tools } = await rpc("/mcp", viewer, "tools/list", {});
  assert.ok(tools.length > 20); assert.deepEqual(tools.filter((tool) => tool.annotations?.readOnlyHint !== true).map((tool) => tool.name), []);
  assert.equal((await web("/approvals", null, { cookie: "" })).status, 401);
});
test("every tool that sounds like a change is locked", async () => {
  const { tools } = await rpc("/mcp-admin", admin, "tools/list", {});
  const open = tools.filter((tool) => tool.annotations?.readOnlyHint === true && /(^|_)(apply|accept|save|grant|approve|disable|initialize)(_|$)|^(create|delete|set|update)_/.test(tool.name)).map((tool) => tool.name);
  assert.deepEqual(open, []);
  // Reminders are the only exception: they write to this server's own list. This fails when another tool joins them,
  // or when the reminder code asks the PBX for anything but a read.
  const own = ["set_reminder", "update_reminder"], code = readFileSync("index.js", "utf8"), reminderCode = readFileSync("reminders-v1.js", "utf8");
  assert.deepEqual(JSON.parse(/\bown: (\[[^\]]*\])/.exec(code)[1]), own); assert.equal(code.match(/\bown: \[/g).length, 1);
  assert.deepEqual([...reminderCode.matchAll(/readPbx\("([a-z_]+)"/g)].map((found) => found[1]).filter((name) => !name.startsWith("get_rest_")), []); assert.doesNotMatch(reminderCode, /adminCall|callWrite|fetch\(|(?:post|put|delete)_rest_/);
  for (const name of own) assert.match(tools.find((tool) => tool.name === name).description, /Changes nothing on the PBX/, name);
  for (const tool of tools) if (tool.annotations?.readOnlyHint !== true && !own.includes(tool.name)) assert.match(tool.description, /a person may have to approve this on their own Vodia MCP page first; you cannot approve it/, tool.name);
});
test("every request that changes something has the second lock", () => {
  for (const file of [...readdirSync(".").filter((name) => /\.m?js$/.test(name)), ...["marketplace-v76", "marketplace-v77"].flatMap((folder) => readdirSync(folder).filter((name) => /\.m?js$/.test(name)).map((name) => `${folder}/${name}`))]) {
    for (const line of readFileSync(file, "utf8").split("\n")) {
      if (/\.send\(new (?:sdk\.)?(?:Create|Accept|Authorize|Delete|Terminate|Run|Put|Associate|Update|Modify|Attach|Start|Stop|Revoke)\w*Command/.test(line) && !/DryRun/.test(line)) assert.match(line, /approved\(/, `${file}: ${line.trim()}`);
    }
  }
});

test("one approval covers one change: the next change waits for its own approval", async () => {
  const before = writes.length;
  const first = await plan({ timeout: "70" }); await call("apply_vodia_change", first);
  await approve((await waiting()).find((one) => one.view.rows[0].after === "70"));
  assert.equal((await call("apply_vodia_change", first)).bad, false); assert.equal(writes.length, before + 1);
  const second = await plan({ timeout: "71" });
  assert.match((await call("apply_vodia_change", second)).text, /NOT DONE YET/); assert.equal(writes.length, before + 1);
  assert.ok((await waiting()).some((one) => one.view.rows[0].after === "71"));
  await web("/approvals/decide", { id: (await waiting()).find((one) => one.view.rows[0].after === "71").id, seal: (await waiting()).find((one) => one.view.rows[0].after === "71").seal, yes: false });
});

test("turning changes off from the server clears a waiting request, and nothing changes", async () => {
  const before = writes.length;
  const change = await plan({ timeout: "72" }); await call("apply_vodia_change", change);
  assert.ok((await waiting()).some((one) => one.view.rows[0].after === "72"));
  assert.equal(cli("changes", "off"), "off");
  assert.ok(!(await waiting()).some((one) => one.view.rows[0].after === "72"));
  assert.match((await call("apply_vodia_change", change)).text, /turned off/); assert.equal(writes.length, before);
  assert.equal(cli("changes", "on"), "on");
});
test("the page shows the result, and a second click cannot apply it twice", async () => {
  const change = await plan({ timeout: "63" }); await call("apply_vodia_change", change);
  const item = (await waiting()).find((one) => one.view.rows[0].after === "63"), before = writes.length;
  assert.equal((await approve(item)).applying, true);
  assert.equal((await approve(item)).status, 409);
  let page; for (let tries = 0; tries < 40; tries++) { page = await web(`/approvals?id=${encodeURIComponent(item.id)}`); if (page.state === "done") break; await new Promise((done) => setTimeout(done, 100)); }
  assert.equal(page.state, "done"); assert.equal(page.failed, false); assert.match(page.result, /applied/i);
  assert.equal(writes.length, before + 1);
  assert.equal((await call("apply_vodia_change", change)).bad, false); assert.equal(writes.length, before + 1);
});
test("a plan tells the AI app what to call next, and still changes nothing", async () => {
  const before = writes.length, made = await call("plan_update_tenant_settings", { domain: "one.example.com", changes: { timeout: "47" }, reason: "The person asked" });
  assert.equal(made.bad, false); assert.match(made.text, /NEXT STEP/); assert.match(made.text, /apply_vodia_change/);
  assert.match(made.text, /nothing until they approve/); assert.equal(writes.length, before);
  const read = await call("list_domains", {}); assert.doesNotMatch(read.text, /NEXT STEP/);
});
test("a batch plan names the batch apply tool in its next step", async () => {
  const before = writes.length, made = await call("plan_account_batch", { domain: "one.example.com", reason: "add one", operations: [{ action: "create", type: "extensions", accounts: "7800" }] });
  assert.equal(made.bad, false, made.text); assert.match(made.text, /NEXT STEP/);
  assert.match(made.text, /Call apply_account_batch now/); assert.doesNotMatch(made.text, /Call apply_vodia_change now/);
  assert.equal(writes.length, before);
});
