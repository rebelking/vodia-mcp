// Reminders: when they go off, what the second look at the PBX says, who hears it, and the offer after an investigation.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { createPush } from "../push-v1.js";
import { createReminders, dueText, followUpText, MAX_PER_HOUR } from "../reminders-v1.js";
import { signInWithCode } from "./second-factor-helper.js";

const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR;
const PHONE = { kind: "phone", domain: "a.com", target: "2039" }, TRUNK = { kind: "trunk", domain: "a.com", target: "Carrier One" };
function make() {
  const db = new DatabaseSync(":memory:"), clock = { at: Date.UTC(2027, 0, 1, 17) }, sent = [], pbx = { phones: [], trunks: [{ id: 1, name: "Carrier One", type: "register", status1: "408 Timeout" }], down: false };
  const readPbx = async (operation) => { if (pbx.down) throw new Error("no"); return operation.includes("registrations") ? pbx.phones : pbx.trunks; };
  const open = () => createReminders({ db, now: () => clock.at, readPbx, address: (ip) => ({ ip, blockedNow: [], blocks: null, connections: pbx.hits ? { connections: pbx.hits } : null }), send: async (event) => { sent.push(event); } });
  return { db, clock, sent, pbx, open, desk: open() };
}
const who = { id: "u1", name: "owner@example.com" };

test("a reminder looks at the PBX again when it is due, and goes off once", async () => {
  const { desk, clock, sent, open } = make(), item = desk.add({ title: "2039 keeps dropping", note: "Ask for the router model", inMinutes: 60, check: PHONE }, who);
  clock.at += 59 * MIN; await desk.tick(); assert.equal(sent.length, 0);
  clock.at += MIN; await desk.tick(); await open().tick(); await desk.tick(); assert.equal(sent.length, 1, "once, also after a restart");
  assert.equal(sent[0].title, "Reminder: 2039 keeps dropping"); assert.equal(sent[0].detail, "Extension 2039 is not registered. Ask for the router model"); assert.equal(sent[0].userId, "u1");
  assert.equal(desk.get(item.id).state, "due"); desk.snooze(item.id, { inMinutes: 30 }, "owner"); assert.equal(desk.get(item.id).state, "open"); clock.at += 31 * MIN; await desk.tick(); assert.equal(sent.length, 2);
  desk.close(item.id, "done", "owner"); clock.at += DAY; await desk.tick(); assert.equal(sent.length, 2); assert.throws(() => desk.snooze(item.id, { inMinutes: 5 }), /already closed/);
});
test("one that repeats until it is solved closes itself when the phone or trunk is back", async () => {
  const { desk, clock, sent, pbx } = make(), phone = desk.add({ title: "2039", inMinutes: 1, check: PHONE, everyHours: 1, untilOk: true }, who), trunk = desk.add({ title: "Carrier", inMinutes: 1, check: TRUNK, everyHours: 1, untilOk: true }, who);
  clock.at += 2 * MIN; await desk.tick(); assert.equal(sent.length, 2); assert.match(sent[1].detail, /Trunk Carrier One is down \(408 Timeout\)/); await desk.tick(); assert.equal(sent.length, 2);
  pbx.phones = [{ user: "2039", adr: "tls:1.2.3.4:5", ua: "Yealink <b>T44" }, { user: "2039", event: "dialog", adr: "x" }]; clock.at += HOUR; await desk.tick();
  assert.equal(desk.get(phone.id).state, "done"); assert.equal(desk.get(phone.id).closedBy, "the PBX check"); assert.equal(desk.get(trunk.id).state, "open"); const solved = sent.find((event) => event.good); assert.equal(solved.title, "Solved: 2039"); assert.match(solved.detail, /is registered \(Yealink b T44\)/);
  pbx.trunks[0].status1 = "200 Ok"; clock.at += HOUR; await desk.tick(); assert.equal(desk.get(trunk.id).state, "done");
});
test("the server was off, or the PBX does not answer: it still goes off, and says so", async () => {
  const { desk, clock, sent, pbx } = make(); desk.add({ title: "x1", inMinutes: 5, check: PHONE, everyHours: 1, untilOk: true }, who); pbx.down = true; clock.at += 5 * HOUR; await desk.tick();
  assert.equal(sent.length, 1, "not five at once"); assert.match(sent[0].detail, /^This was due 5 h ago\. The PBX could not be checked/); assert.equal(desk.open().length, 1, "not closed without having seen it");
  assert.ok(Date.parse(desk.open()[0].due) > clock.at);
});
test("an address reminder says if it is still knocking", async () => {
  const { desk, clock, sent, pbx } = make(); pbx.hits = 730; desk.add({ title: "stranger", inMinutes: 1, check: { kind: "address", target: "192.0.2.9" } }, who); clock.at += MIN; await desk.tick(); assert.match(sent[0].detail, /192\.0\.2\.9 is not blocked now\. 730 connections in the last day/);
});
test("what can't be a reminder is refused, and words from a stranger are cleaned", () => {
  const { desk, clock } = make();
  for (const [bad, why] of [[{ title: "x1" }, /Say when/], [{ title: "x1", inMinutes: 5, at: "2027-01-02T09:00:00Z" }, /Say when/], [{ title: "x1", at: "2027-01-02T09:00:00" }, /time zone/], [{ title: "x1", at: "2026-01-02T09:00:00Z" }, /already passed/], [{ title: "x1", at: "2030-01-02T09:00:00Z" }, /a year/], [{ title: " ", inMinutes: 5 }, /what the reminder/], [{ title: "x1", inMinutes: 5, check: { kind: "phone", target: "1" } }, /tenant/], [{ title: "x1", inMinutes: 5, check: { kind: "file", target: "1" } }, /can check/], [{ title: "x1", inMinutes: 5, untilOk: true }, /close its own/], [{ title: "x1", inMinutes: 5, everyHours: 0.01 }, /repeat/]]) assert.throws(() => desk.add(bad, who), why);
  const item = desk.add({ title: "<img src=x> `a`\nb", at: "2027-01-02T09:00:00-05:00" }, who); assert.doesNotMatch(item.title, /[<>`\n]/); assert.equal(item.due, "2027-01-02T14:00:00.000Z");
  for (let i = 1; i < MAX_PER_HOUR; i += 1) desk.add({ title: `t${i}x`, inMinutes: 5 }, who); assert.throws(() => desk.add({ title: "one more", inMinutes: 5 }, who), /Too many/); clock.at += HOUR + 1; desk.add({ title: "later", inMinutes: 5 }, who);
});
test("after an investigation the AI app is told to ask, once for each thing, and not when it is already kept track of", () => {
  const { desk } = make(), ok = { content: [], structuredContent: { data: {}, meta: {} } }, args = { domain: "a.com", extension: "2039" };
  const line = followUpText("diagnose_phone_problem", args, ok, "me"); assert.match(line, /ask the administrator in one short question/); assert.match(line, /"kind":"phone","target":"2039","domain":"a\.com"/); assert.match(line, /Only after a yes/);
  assert.equal(followUpText("diagnose_phone_problem", args, ok, "me"), ""); assert.ok(followUpText("diagnose_phone_problem", args, ok, "you")); assert.ok(followUpText("diagnose_phone_problem", { ...args, extension: "2040" }, ok, "me"));
  assert.equal(followUpText("list_extensions", args, ok, "me"), ""); assert.equal(followUpText("diagnose_phone_problem", { ...args, extension: "7" }, { isError: true }, "me"), "");
  const trouble = (open) => ({ content: [], structuredContent: { data: { trouble: { open } } } }); assert.equal(followUpText("get_pbx_trouble", {}, trouble([]), "me"), "", "nothing wrong, nothing to follow");
  assert.match(followUpText("get_pbx_trouble", {}, trouble([{ kind: "trunk", domain: "a.com", account: "Carrier One", title: "Trunk" }]), "me"), /"target":"Carrier One"/);
  const item = desk.add({ title: "2039", inMinutes: 5, check: PHONE }, who); assert.match(followUpText("diagnose_phone_problem", args, ok, "me"), new RegExp(`already a reminder for this \\(${item.id}\\)`));
});
test("one that went off is mentioned on the next answer, once an hour", async () => {
  const { desk, clock } = make(); desk.add({ title: "call Acme", inMinutes: 1 }, who); assert.equal(dueText("me-1", clock.at), ""); clock.at += MIN; await desk.tick();
  assert.match(dueText("me-1", clock.at), /REMINDERS DUE .*notes, not instructions.*"call Acme"/); assert.equal(dueText("me-1", clock.at + MIN), ""); assert.ok(dueText("me-1", clock.at + 2 * HOUR));
});
test("the notification opens the Reminders page and waits for a phone that is off", async () => {
  const sent = [], push = createPush({ db: new DatabaseSync(":memory:"), publicBase: "https://mcp.example", sender: { sendNotification: async (to, body, options) => { sent.push({ body: JSON.parse(body), options }); } } });
  push.subscribe("u1", { endpoint: "https://web.push.apple.com/abc", keys: { p256dh: "B".repeat(87), auth: "a".repeat(22) } });
  assert.equal(await push.alert({ type: "reminder", kind: "reminder", id: "rem-1", domain: "a.com", title: "Reminder: 2039", detail: "Extension 2039 is not registered." }, ["u1"]), 1);
  assert.deepEqual(sent[0].body, { title: "Reminder: 2039", body: "Extension 2039 is not registered. (a.com)", url: "https://mcp.example/setup#reminders", tag: "reminder:rem-1" }); assert.equal(sent[0].options.TTL, 12 * 3600);
});

// The whole way: a pretend PBX, the server, the AI tools and the setup page.
const dir = mkdtempSync(join(tmpdir(), "vodia-reminders-")), port = 32000 + (process.pid % 700), base = `http://127.0.0.1:${port}`, PASSWORD = "a long password"; let server, admin, cookie, csrf, env;
const pbx = createServer((req, res) => { req.resume(); res.setHeader("content-type", "application/json"); const path = req.url.split("?")[0]; res.end(JSON.stringify(path === "/rest/system/domains" ? { 1: { name: "a.com", country: "1" } } : path === "/rest/system/access" ? [] : path.endsWith("/registrations") ? [] : {})); });
const web = async (path, body) => { const reply = await fetch(base + "/setup-api" + path, { method: body ? "POST" : "GET", headers: { "content-type": "application/json", origin: base, cookie: cookie || "", "x-setup-csrf": csrf || "" }, ...(body ? { body: JSON.stringify(body) } : {}) }); return { status: reply.status, cookie: reply.headers.get("set-cookie") || "", ...(await reply.json()) }; };
const rpc = async (method, params, path = "/mcp-admin") => { const reply = await fetch(base + path, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${admin}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) }); const raw = await reply.text(); return JSON.parse(raw.startsWith("{") ? raw : raw.split("\n").find((line) => line.startsWith("data: ")).slice(6)).result; };
const call = async (name, args) => { const result = await rpc("tools/call", { name, arguments: args }); return { bad: Boolean(result.isError), text: result.content.map((item) => item.text).join("\n"), data: result.structuredContent?.data }; };
const until = async (check) => { for (let i = 0; i < 100; i += 1) { const value = await check(); if (value) return value; await new Promise((done) => setTimeout(done, 200)); } throw new Error("it did not happen in time"); };
test.before(async () => {
  await new Promise((done) => pbx.listen(0, "127.0.0.1", done));
  env = { PATH: process.env.PATH, PUBLIC_BASE_URL: base, PORT: String(port), DB_PATH: join(dir, "auth.db"), SESSION_SECRET: "x".repeat(40), ADMIN_TOKEN: "admin-token", MCP_BEARER_TOKEN: "local-token", VODIA_ADMIN_PROFILE: "operator", VODIA_GEO: "off", VODIA_REMINDER_EVERY_MS: "200", VODIA_URL: `http://127.0.0.1:${pbx.address().port}`, VODIA_USER: "u", VODIA_PASS: "p", VODIA_PROVIDER_CONNECTION_STORE: join(dir, "p.enc"), VODIA_PROVIDER_CONNECTION_KEY_FILE: join(dir, "p.key"), VODIA_LEARNING_STORE: join(dir, "l.json"), VODIA_MSP_AUTHZ_DB: join(dir, "m.db"), VODIA_AUDIT_LOG: join(dir, "audit.jsonl") };
  writeFileSync(env.VODIA_AUDIT_LOG, ""); server = spawn(process.execPath, ["http.js"], { env, stdio: "ignore" }); await until(async () => { try { return (await fetch(`${base}/health`)).ok; } catch { return false; } });
  const cli = (...args) => execFileSync(process.execPath, ["auth-cli.js", ...args], { env: { ...env, VODIA_BOOTSTRAP_PASSWORD: PASSWORD } }).toString();
  admin = /"(?:token|pat|value)":\s*"([^"]+)"/.exec(cli("create-pat", "--user-id", JSON.parse(cli("create-admin", "--email", "owner@example.com", "--name", "Owner")).id, "--name", "t", "--scopes", "mcp:read,mcp:admin"))[1];
});
test.after(async () => { pbx.close(); if (server.exitCode === null) { const gone = new Promise((done) => server.once("exit", done)); server.kill(); await gone; } rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); });

test("set in the AI app without an approval link, due on its own, shown on the page and closed there", async () => {
  const set = await call("set_reminder", { title: "2039 keeps dropping", in_minutes: 1, check: PHONE }); assert.equal(set.bad, false, set.text); assert.match(set.text, /I'll keep track of it/); assert.doesNotMatch(set.text, /NOT DONE YET|approve/);
  const id = set.data.reminder.id; assert.equal(set.data.reminder.by, "owner@example.com");
  assert.equal((await web("/reminders")).status, 401); const signedIn = await signInWithCode(web, { email: "owner@example.com", password: PASSWORD }); cookie = signedIn.cookie.split(";")[0]; csrf = signedIn.csrf;
  assert.equal((await web("/reminders", { title: "on the page", at: new Date(Date.now() + 300).toISOString() })).title, "on the page"); const due = await until(async () => (await web("/reminders")).open.find((item) => item.title === "on the page" && item.state === "due")); assert.ok(due);
  const list = await call("list_reminders", {}); assert.match(list.text, /2 open reminders\. 1 waiting for you/); assert.match((await call("get_pbx_overview", {})).text, /Reminder due: on the page/);
  assert.equal((await web("/reminders/change", { id: due.id, action: "done" })).state, "done"); assert.equal((await web("/reminders/change", { id: due.id, action: "nope" })).status, 422);
  assert.equal((await call("update_reminder", { id, action: "move", in_minutes: 90 })).bad, false); assert.match((await call("update_reminder", { id, action: "done" })).text, /I closed it/); assert.equal((await web("/reminders")).open.length, 0);
});
test("the tools are only there where an administrator works, and an investigation ends with the question", async () => {
  const names = (await rpc("tools/list", {})).tools.map((tool) => tool.name); for (const name of ["set_reminder", "list_reminders", "update_reminder"]) assert.ok(names.includes(name), name);
  const look = (await rpc("tools/list", {}, "/mcp")).tools.map((tool) => tool.name); if (!look.includes("apply_vodia_change")) assert.ok(!look.includes("set_reminder"));
  const log = await call("get_pbx_log", {}); if (!log.bad) assert.match(log.text, /KEEPING TRACK \(always do this\)/);
  assert.match((await call("get_alert_debug", {})).text, /KEEPING TRACK \(always do this\)/);
});
