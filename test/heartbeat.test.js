// The outside check: a sign of life only while this server really looks after the PBX, and a secret address.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { createHeartbeat, readAddress, reasonToHold } from "../heartbeat-v1.js";
import { proof, signInWithCode } from "./second-factor-helper.js";

const ADDRESS = "https://hc-ping.com/0a1b2c3d-secret-code", MIN = 60_000, T = Date.parse("2027-01-02T12:00:00Z"), iso = (at) => new Date(at).toISOString();
const good = (at) => ({ watch: { watching: true, lastCheck: iso(at), lastError: null }, pbxDown: false, lookedAt: at, alerts: [] });
function make(reply = () => ({ ok: true, status: 200, text: async () => "OK" })) { const box = { at: T, calls: [], log: [], state: null, reply }; const beat = createHeartbeat({ db: new DatabaseSync(":memory:"), ownHost: "mcp.example.com", now: () => box.at, audit: (...args) => box.log.push(args), state: () => box.state ? box.state(box.at) : good(box.at), call: async (...args) => { box.calls.push(args); return box.reply(); } }); return { beat, box }; }

test("it calls every time while all is well, sends nothing about the PBX and never shows the address", async () => {
  const { beat, box } = make(); assert.equal(await beat.tick(), false); assert.equal(box.calls.length, 0, "off until somebody turns it on"); assert.equal(beat.need(), null);
  const view = await beat.save(ADDRESS, "me"); assert.equal(view.on, true); assert.equal(view.service, "hc-ping.com"); assert.equal(await beat.tick(), true); assert.equal(box.calls.length, 2);
  const [address, options] = box.calls[1]; assert.equal(address, ADDRESS); assert.equal(options.method, "GET"); assert.equal(options.body, undefined); assert.equal(options.redirect, "error"); assert.deepEqual(options.headers, { "user-agent": "vodia-mcp" });
  assert.doesNotMatch(JSON.stringify([beat.view(), box.log]), /secret-code/); beat.remove("me"); assert.equal(await beat.tick(), false); assert.equal(beat.view().on, false);
});
test("a sign of life means it is watching", () => {
  const ask = (extra) => reasonToHold({ ...good(T), startedAt: T - 60 * MIN, now: T, ...extra }); assert.equal(ask({}), "");
  assert.match(ask({ watch: { watching: false } }), /not running/); assert.match(ask({ lookedAt: T - 10 * MIN }), /stopped looking/); assert.match(ask({ watch: { watching: true, lastCheck: iso(T - 15 * MIN) } }), /phone and trunk watch stopped/);
  assert.equal(ask({ watch: { watching: true, lastCheck: iso(T - 60 * MIN), lastError: "timeout" }, pbxDown: true }), "", "a silent PBX is told by this server itself"); assert.equal(reasonToHold({ watch: { watching: true, lastCheck: null }, lookedAt: 0, alerts: [], startedAt: T - MIN, now: T }), "", "right after a start");
  const alert = (channel, outcome) => ({ channel, outcome }); assert.match(ask({ alerts: [alert("phone", "failed"), alert("phone", "sent")] }), /could not be delivered/); assert.match(ask({ alerts: [alert("phone", "no_phone")] }), /could not be delivered/);
  assert.equal(ask({ alerts: [alert("phone", "sent"), alert("phone", "failed")] }), "", "it works again"); assert.equal(ask({ alerts: [alert("phone", "failed"), alert("email", "sent")] }), "", "the email arrived"); assert.equal(ask({ alerts: [alert("phone", "skipped"), alert("phone", "sent")] }), "");
});
test("when it holds back or can't get through, the administrator can see why", async () => {
  const { beat, box } = make(); await beat.save(ADDRESS, "me"); box.state = (at) => ({ ...good(at), watch: { watching: false } }); assert.equal(await beat.tick(), false); assert.equal(box.calls.length, 1); assert.match(beat.view().held, /not running/); assert.match(beat.need().text, /not running/);
  box.state = () => { throw new Error("x"); }; assert.equal(await beat.tick(), false); assert.match(beat.view().held, /could not check itself/); box.state = null; assert.equal(await beat.tick(), true); assert.equal(beat.need(), null);
  box.reply = () => { throw new TypeError(`fetch failed ${ADDRESS}`); }; await beat.tick(); assert.match(beat.view().problem, /could not be reached/); assert.equal(beat.need(), null, "one miss is not news"); box.at += 20 * MIN; await beat.tick(); assert.match(beat.need().title, /not getting through/); assert.doesNotMatch(JSON.stringify(box.log), /secret-code/);
  box.reply = () => ({ ok: true, status: 200, text: async () => "OK" }); await beat.tick(); assert.equal(beat.need(), null);
});
test("a wrong address is not saved", async () => {
  for (const [text, says] of [["hello", /whole address/], ["http://hc-ping.com/abc", /https/], ["https://mcp.example.com/health", /on this server/], ["https://localhost/x", /on this server/], ["https://hc-ping.com/", /home page/], [`${ADDRESS}/fail`, /failure/], ["https://u:p@hc-ping.com/x", /not an address/]]) assert.throws(() => readAddress(text, "mcp.example.com"), says, text);
  assert.equal(readAddress("https://kuma.example.org/api/push/abc?status=up&msg=OK"), "https://kuma.example.org/api/push/abc?status=up&msg=OK");
  for (const [reply, says] of [[{ ok: false, status: 404, text: async () => "" }, /answered 404/], [{ ok: true, status: 200, text: async () => "OK (not found)" }, /does not know/], [{ ok: true, status: 200, text: async () => '{"ok":false}' }, /does not know/]]) { const { beat } = make(() => reply); await assert.rejects(beat.save(ADDRESS, "me"), says); assert.equal(beat.view().on, false); }
});
test("the test is quiet for ten minutes and then goes on by itself", async () => {
  const { beat, box } = make(); assert.throws(() => beat.pause("me"), /Save an address/); await beat.save(ADDRESS, "me"); assert.ok(beat.pause("me").pausedUntil); box.at += 9 * MIN; assert.equal(await beat.tick(), false); box.at += 2 * MIN; assert.equal(await beat.tick(), true); assert.equal(beat.view().pausedUntil, null);
});

// The whole way: a pretend service, the server, and what happens when it dies.
const dir = mkdtempSync(join(tmpdir(), "vodia-heartbeat-")), port = 7000 + (process.pid % 900), base = `http://127.0.0.1:${port}`, PASSWORD = "a long password"; let server, admin, cookie, csrf, calls = 0;
const service = createServer((req, res) => { if (req.url === "/ping/secret-code") calls += 1; res.end("OK"); });
const pbx = createServer((req, res) => { req.resume(); res.setHeader("content-type", "application/json"); const path = req.url.split("?")[0]; res.end(JSON.stringify(path === "/rest/system/domains" ? { 1: { name: "a.com" } } : path === "/rest/system/status" ? { version: "70.10", uptime: 90000, fsstat: "20%" } : path === "/rest/system/license" ? { licensed: true } : /access$|registrations$|weblogin$/.test(path) ? [] : {})); });
const web = async (path, body) => { const reply = await fetch(base + "/setup-api" + path, { method: body ? "POST" : "GET", headers: { "content-type": "application/json", origin: base, cookie: cookie || "", "x-setup-csrf": csrf || "" }, ...(body ? { body: JSON.stringify(body) } : {}) }); return { status: reply.status, cookie: reply.headers.get("set-cookie") || "", ...(await reply.json()) }; };
const call = async (name, args) => { const reply = await fetch(base + "/mcp-admin", { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${admin}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }) }); return reply.text(); };
const until = async (check) => { for (let i = 0; i < 150; i += 1) { if (await check()) return; await new Promise((done) => setTimeout(done, 100)); } throw new Error("it did not happen in time"); };
const wait = (ms) => new Promise((done) => setTimeout(done, ms));
test.before(async () => {
  await Promise.all([service, pbx].map((one) => new Promise((done) => one.listen(0, "127.0.0.1", done))));
  const env = { PATH: process.env.PATH, PUBLIC_BASE_URL: base, PORT: String(port), DB_PATH: join(dir, "auth.db"), SESSION_SECRET: "x".repeat(40), ADMIN_TOKEN: "admin-token", MCP_BEARER_TOKEN: "local-token", VODIA_ADMIN_PROFILE: "operator", VODIA_GEO: "off", VODIA_THREATS: "off", VODIA_HEALTH_EVERY_MS: "300", VODIA_HEARTBEAT_EVERY_MS: "150", VODIA_URL: `http://127.0.0.1:${pbx.address().port}`, VODIA_USER: "u", VODIA_PASS: "p", VODIA_PROVIDER_CONNECTION_STORE: join(dir, "p.enc"), VODIA_PROVIDER_CONNECTION_KEY_FILE: join(dir, "p.key"), VODIA_LEARNING_STORE: join(dir, "l.json"), VODIA_MSP_AUTHZ_DB: join(dir, "m.db"), VODIA_AUDIT_LOG: join(dir, "audit.jsonl") };
  writeFileSync(env.VODIA_AUDIT_LOG, ""); server = spawn(process.execPath, ["http.js"], { env, stdio: "ignore" }); await until(async () => { try { return (await fetch(`${base}/health`)).ok; } catch { return false; } });
  const cli = (...args) => execFileSync(process.execPath, ["auth-cli.js", ...args], { env: { ...env, VODIA_BOOTSTRAP_PASSWORD: PASSWORD } }).toString();
  admin = /"(?:token|pat|value)":\s*"([^"]+)"/.exec(cli("create-pat", "--user-id", JSON.parse(cli("create-admin", "--email", "owner@example.com", "--name", "Owner")).id, "--name", "t", "--scopes", "mcp:read,mcp:admin"))[1];
  const signedIn = await signInWithCode(web, { email: "owner@example.com", password: PASSWORD }); cookie = signedIn.cookie.split(";")[0]; csrf = signedIn.csrf;
});
test.after(async () => { service.close(); pbx.close(); if (server.exitCode === null && !server.killed) { const gone = new Promise((done) => server.once("exit", done)); server.kill(); await gone; } rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); });
test("the service hears the server while it lives, not during a test, and not once it is dead", async () => {
  assert.match(await call("get_alert_debug", {}), /Outside check: off, so nobody tells/); assert.notEqual((await web("/outside-check", { address: ADDRESS })).status, 200, "it needs proof"); assert.equal((await web("/outside-check", { address: "http://x/y", proof: proof(PASSWORD) })).status, 422);
  // A pretend service has no certificate, so its address goes straight into the settings.
  const db = new DatabaseSync(join(dir, "auth.db")); db.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES ('outside_check',?,0,'test')").run(JSON.stringify({ address: `http://127.0.0.1:${service.address().port}/ping/secret-code` })); db.close();
  await until(() => calls >= 3); const view = await web("/outside-check"); assert.equal(view.on, true); assert.ok(view.lastOk); assert.doesNotMatch(JSON.stringify(view), /secret-code/); const told = await call("get_alert_debug", {}); assert.match(told, /Outside check: on at/); assert.doesNotMatch(told, /secret-code/);
  assert.ok((await web("/outside-check/test", { proof: proof(PASSWORD) })).pausedUntil); await wait(300); const quiet = calls; await wait(700); assert.equal(calls, quiet, "quiet during the test");
  assert.equal((await web("/outside-check/remove", { proof: proof(PASSWORD) })).on, false); const again = new DatabaseSync(join(dir, "auth.db")); again.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES ('outside_check',?,0,'test')").run(JSON.stringify({ address: `http://127.0.0.1:${service.address().port}/ping/secret-code` })); again.close(); await until(() => calls > quiet);
  assert.doesNotMatch(readFileSync(join(dir, "audit.jsonl"), "utf8"), /secret-code/); const gone = new Promise((done) => server.once("exit", done)); server.kill("SIGKILL"); await gone; await wait(200); const last = calls; await wait(700); assert.equal(calls, last, "a dead server is silent");
});
