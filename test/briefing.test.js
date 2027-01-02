// The morning briefing: what needs the administrator, what is routine, when it goes out, and that it never says
// "all good" when the watch could not see the PBX.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { briefingText, buildBriefing, createBriefing, localNow } from "../briefing-v1.js";
import { createPush } from "../push-v1.js";
import { signInWithCode } from "./second-factor-helper.js";

const HOUR = 3_600_000, DAY = 24 * HOUR, NOW = Date.parse("2027-01-02T13:00:00Z");
const ago = (ms) => new Date(NOW - ms).toISOString();
const drop = (back, minutes = 1, extra = {}) => ({ id: "x", kind: "phone", domain: "a.com", name: "extension 2039 (Grandstream)", start: ago(back), end: ago(back - minutes * 60000), how: "back", minutes, ...extra });
const quiet = { trouble: () => ({ watching: true, lastCheck: ago(30000), open: [] }), outages: () => ({ items: [] }), security: () => ({ totals: { addresses: 0, blocks: 0, customersBlocked: 0, signIns: 0 } }), reminders: () => [], waiting: () => [] };
const brief = (sources = {}, options = {}) => buildBriefing({ ...quiet, ...sources }, { now: NOW, ...options });

test("a quiet night is one line", () => { const b = brief(); assert.equal(b.good, true); assert.equal(b.headline, "All good. Nothing needs you."); assert.equal(briefingText(b), "Last 24 h: nothing went down."); });
test("it never says all good when the PBX could not be seen", () => {
  for (const trouble of [() => ({ watching: true, lastCheck: ago(2 * HOUR), open: [] }), () => ({ watching: true, lastCheck: null, open: [] }), () => ({ watching: false, lastCheck: ago(1), open: [] })]) { const b = brief({ trouble }); assert.equal(b.good, false); assert.match(b.needs[0].title, /can't see the PBX/); }
  const b = brief({ security: () => { throw new Error("x"); } }); assert.equal(b.good, false); assert.match(b.headline, /not everything could be checked/); assert.match(briefingText(b), /Could not read the security watch/);
});
test("what needs you comes first, with what was found out", () => {
  const b = brief({ trouble: () => ({ watching: true, lastCheck: ago(1000), open: [{ title: "Trunk One is down", domain: "a.com", detail: "raw", found: { cause: "The provider refuses the login (403).", next: "Check the password." } }] }),
    reminders: () => [{ title: "Call Acme", state: "due", due: ago(HOUR), note: "about the router" }, { title: "Later", state: "open", due: new Date(NOW + HOUR).toISOString() }, { title: "Next week", state: "open", due: new Date(NOW + 7 * DAY).toISOString() }],
    waiting: () => [{ title: "Delete extension 99" }], security: () => ({ totals: { addresses: 6, blocks: 20, customersBlocked: 1, signIns: 2 } }) });
  assert.equal(b.headline, "5 things need you."); assert.deepEqual(b.needs.map((item) => item.kind), ["trouble", "security", "security", "reminder", "approval"]); assert.match(b.needs[0].text, /refuses the login \(403\)\. Check the password/); assert.deepEqual(b.ahead.map((item) => item.title), ["Later"]);
  assert.match(briefingText(b), /^\u2022 Trunk One is down\n.*\n.*\n\u2022 and 2 more\nLast 24 h: The PBX blocked 6 addresses \(20 times\)/); assert.ok(briefingText(b).length <= 330); assert.equal(brief({ reminders: () => [{ title: "<b>x`\n", state: "due", due: ago(1) }] }).needs[0].title, "Reminder: b x");
});
test("a phone that drops every night is routine, one that is new or stays away is news", () => {
  const nights = [0, 1, 2, 3, 4, 5, 6].map((n) => drop(8 * HOUR + n * DAY)), fresh = drop(3 * HOUR, 40, { name: "extension 2004 (Yealink)" });
  const b = brief({ outages: (days) => ({ items: days === 1 ? [nights[0], fresh] : [...nights, fresh] }) });
  assert.deepEqual(b.happened.map((item) => [item.title, item.routine, item.text]), [["Extension 2004 (Yealink)", false, "40 min"], ["Extension 2039 (Grandstream)", true, "1 min, short, on 7 of the last 7 days"]]); assert.equal(b.good, true); assert.match(briefingText(b), /Extension 2004 \(Yealink\) \(40 min\), 1 routine short drop/);
  const long = nights.map((item, n) => n === 2 ? { ...item, minutes: 90 } : item); assert.equal(brief({ outages: (days) => ({ items: days === 1 ? [long[0]] : long }) }).happened[0].routine, false);
  const twice = brief({ outages: () => ({ items: [drop(HOUR, 3), drop(2 * HOUR, 9)] }) }); assert.equal(twice.happened.length, 1); assert.match(twice.happened[0].text, /^2 times, longest 9 min/);
});
function make(at) { const db = new DatabaseSync(":memory:"); db.exec("CREATE TABLE mcp_settings (name TEXT PRIMARY KEY, value TEXT, changed_at INTEGER, changed_by TEXT)"); const clock = { at: Date.parse(at) }, sent = []; const desk = createBriefing({ db, now: () => clock.at, send: (event) => sent.push(event), sources: { ...quiet, trouble: () => ({ watching: true, lastCheck: new Date(clock.at).toISOString(), open: [] }) } }); return { desk, clock, sent }; }
const ON = { on: true, time: "08:00", zone: "America/New_York" };
test("it goes out once a day at that time where the administrator is, also when the clocks change", async () => {
  const { desk, clock, sent } = make("2027-03-13T12:00:00Z"); assert.equal(await desk.tick(), false, "off until someone turns it on"); desk.save(ON, "me");
  const go = async (at) => { clock.at = Date.parse(at); return desk.tick(); };
  assert.equal(await go("2027-03-13T12:59:00Z"), false); assert.equal(await go("2027-03-13T13:00:20Z"), true, "8:00 in winter"); assert.equal(await go("2027-03-13T13:01:00Z"), false);
  assert.equal(await go("2027-03-14T11:59:00Z"), false); assert.equal(await go("2027-03-14T12:00:20Z"), true, "8:00 in summer"); assert.equal(sent.length, 2); assert.equal(sent[0].title, "Morning briefing: all good");
  assert.equal(await go("2027-03-15T14:30:00Z"), true, "the server was down at 8"); assert.equal(await go("2027-03-16T20:00:00Z"), false, "in the afternoon it is no morning briefing"); assert.equal(localNow("America/New_York", Date.parse("2027-01-01T05:00:00Z")).minute, 0);
});
test("turned on after that time it starts tomorrow, and on weekdays Monday covers the weekend", async () => {
  const { desk, clock, sent } = make("2027-01-01T19:00:00Z"); desk.save({ ...ON, days: "weekdays" }, "me"); assert.equal(await desk.tick(), false);
  for (const day of ["02", "03"]) { clock.at = Date.parse(`2027-01-${day}T13:00:30Z`); assert.equal(await desk.tick(), false, "weekend"); } clock.at = Date.parse("2027-01-04T13:00:30Z"); assert.equal(await desk.tick(), true); assert.equal(sent[0].briefing.hours, 72);
  desk.save({ ...ON, on: false }, "me"); clock.at += DAY; assert.equal(await desk.tick(), false);
  desk.save({ ...ON, time: "09:00" }, "me"); desk.save({ ...ON, time: "08:00" }, "me"); assert.equal(await desk.tick(), false, "saving again does not send it twice");
  for (const bad of [{ ...ON, time: "8" }, { ...ON, zone: "" }, { ...ON, zone: "Mars/One" }]) assert.throws(() => desk.save(bad, "me"), /Choose a time/);
});
test("the notification keeps its lines, and the phone shows all of it", async () => {
  const sent = [], push = createPush({ db: new DatabaseSync(":memory:"), publicBase: "https://mcp.example", sender: { sendNotification: async (_to, body) => { sent.push(JSON.parse(body)); } } }); push.subscribe("u1", { endpoint: "https://web.push.apple.com/abc", keys: { p256dh: "B".repeat(87), auth: "a".repeat(22) } });
  await push.alert({ type: "briefing", kind: "briefing", id: "morning", title: "Morning briefing: 1 thing needs you", detail: "\u2022 one\nLast 24 h: nothing went down." }, ["u1"]); assert.deepEqual(sent[0], { title: "Morning briefing: 1 thing needs you", body: "\u2022 one\nLast 24 h: nothing went down.", url: "https://mcp.example/setup#briefing", tag: "briefing" });
  const worker = readFileSync(new URL("../setup/sw.js", import.meta.url), "utf8"); assert.ok(Number(/data\.body \|\| ""\)\.slice\(0, (\d+)\)/.exec(worker)[1]) >= 400, "the phone must not cut off what to do next");
});

// The whole way: a pretend PBX, the server, the page and the AI tool.
const dir = mkdtempSync(join(tmpdir(), "vodia-briefing-")), port = 9000 + (process.pid % 900), base = `http://127.0.0.1:${port}`, PASSWORD = "a long password"; let server, admin, cookie, csrf;
const pbx = createServer((req, res) => { req.resume(); res.setHeader("content-type", "application/json"); const path = req.url.split("?")[0]; res.end(JSON.stringify(path === "/rest/system/domains" ? { 1: { name: "a.com", country: "1" } } : path === "/rest/system/status" ? { version: "70.10", uptime: 90000, fsstat: "91%" } : path === "/rest/system/license" ? { licensed: true } : /access$|registrations$/.test(path) ? [] : {})); });
const web = async (path, body) => { const reply = await fetch(base + "/setup-api" + path, { method: body ? "POST" : "GET", headers: { "content-type": "application/json", origin: base, cookie: cookie || "", "x-setup-csrf": csrf || "" }, ...(body ? { body: JSON.stringify(body) } : {}) }); return { status: reply.status, cookie: reply.headers.get("set-cookie") || "", ...(await reply.json()) }; };
const call = async (name, args) => { const reply = await fetch(base + "/mcp-admin", { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${admin}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }) }); const raw = await reply.text(), result = JSON.parse(raw.startsWith("{") ? raw : raw.split("\n").find((line) => line.startsWith("data: ")).slice(6)).result; return { bad: Boolean(result.isError), text: result.content.map((item) => item.text).join("\n") }; };
const until = async (check) => { for (let i = 0; i < 150; i += 1) { const value = await check(); if (value) return value; await new Promise((done) => setTimeout(done, 200)); } throw new Error("it did not happen in time"); };
test.before(async () => {
  await new Promise((done) => pbx.listen(0, "127.0.0.1", done));
  const env = { PATH: process.env.PATH, PUBLIC_BASE_URL: base, PORT: String(port), DB_PATH: join(dir, "auth.db"), SESSION_SECRET: "x".repeat(40), ADMIN_TOKEN: "admin-token", MCP_BEARER_TOKEN: "local-token", VODIA_ADMIN_PROFILE: "operator", VODIA_GEO: "off", VODIA_HEALTH_EVERY_MS: "300", VODIA_BRIEFING_EVERY_MS: "200", VODIA_URL: `http://127.0.0.1:${pbx.address().port}`, VODIA_USER: "u", VODIA_PASS: "p", VODIA_PROVIDER_CONNECTION_STORE: join(dir, "p.enc"), VODIA_PROVIDER_CONNECTION_KEY_FILE: join(dir, "p.key"), VODIA_LEARNING_STORE: join(dir, "l.json"), VODIA_MSP_AUTHZ_DB: join(dir, "m.db"), VODIA_AUDIT_LOG: join(dir, "audit.jsonl") };
  writeFileSync(env.VODIA_AUDIT_LOG, ""); server = spawn(process.execPath, ["http.js"], { env, stdio: "ignore" }); await until(async () => { try { return (await fetch(`${base}/health`)).ok; } catch { return false; } });
  const cli = (...args) => execFileSync(process.execPath, ["auth-cli.js", ...args], { env: { ...env, VODIA_BOOTSTRAP_PASSWORD: PASSWORD } }).toString();
  admin = /"(?:token|pat|value)":\s*"([^"]+)"/.exec(cli("create-pat", "--user-id", JSON.parse(cli("create-admin", "--email", "owner@example.com", "--name", "Owner")).id, "--name", "t", "--scopes", "mcp:read,mcp:admin"))[1];
});
test.after(async () => { pbx.close(); if (server.exitCode === null) { const gone = new Promise((done) => server.once("exit", done)); server.kill(); await gone; } rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); });
test("asked for in the AI app, turned on on the page, and sent", async () => {
  assert.equal((await web("/briefing")).status, 401); const signedIn = await signInWithCode(web, { email: "owner@example.com", password: PASSWORD }); cookie = signedIn.cookie.split(";")[0]; csrf = signedIn.csrf;
  await until(async () => (await web("/briefing")).now.needs.some((item) => /disk is filling up/.test(item.title)));
  const asked = await call("get_briefing", {}); assert.equal(asked.bad, false, asked.text); assert.match(asked.text, /disk is filling up/); assert.match(asked.text, /turns that on on the setup page/);
  assert.equal((await web("/briefing", { ...ON, zone: "x" })).status, 422); assert.equal((await web("/briefing", { ...ON, zone: "UTC" })).on, true); assert.match((await call("get_briefing", {})).text, /goes out every day at 08:00 \(UTC\)/);
  assert.match((await web("/briefing/send", {})).headline, /need/); assert.match((await call("get_alert_debug", {})).text, /Briefing "Morning briefing: \d things? needs? you"/);
});
