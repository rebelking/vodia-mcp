// Schedules: open times and time zones, the person's page, the voice agent's key, and the agent that books into it.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { proof, signInWithCode } from "./second-factor-helper.js";
import { addDays, book, cleanHours, createSchedule, dayTimes, getSchedule, listSchedules, localDate, localTime, moment, openTimes, setScheduleStore } from "../schedule-v1.js";
import { buildAgentScript, CALENDAR_PLACEHOLDER, readAgentScript } from "../voice-agents-v1.js";
import { testAgentCalls } from "../voice-test-v1.js";
import { redactSensitive } from "../redact.js";

const NY = "America/New_York", ALL = Object.fromEntries(["mon", "tue", "wed", "thu", "fri", "sat", "sun"].map((day) => [day, [["09:00", "12:00"], ["13:00", "17:00"]]]));
setScheduleStore(new DatabaseSync(":memory:"));
const today = localDate(NY, Date.now() / 1000), tomorrow = addDays(today, 1);

test("times follow the wall clock through both clock changes", () => {
  assert.equal(new Date(moment(NY, "2027-01-04", "09:00") * 1000).toISOString(), "2027-01-04T14:00:00.000Z");
  assert.equal(new Date(moment(NY, "2027-07-05", "09:00") * 1000).toISOString(), "2027-07-05T13:00:00.000Z");
  assert.equal(moment(NY, "2027-03-14", "02:30"), null, "that time is skipped when the clocks go forward");
  for (const zone of [NY, "Asia/Tokyo", "Asia/Kolkata", "Pacific/Auckland", "UTC"]) for (const date of ["2027-03-14", "2027-11-07", "2027-04-04"]) { const at = moment(zone, date, "09:30"); assert.equal(`${localDate(zone, at)} ${localTime(zone, at)}`, `${date} 09:30`); }
});
test("hours are checked, and lunch is never offered", () => {
  assert.throws(() => cleanHours({ mon: [["17:00", "09:00"]] }), /after the opening/);
  assert.throws(() => cleanHours({ mon: [["09:00", "12:00"], ["11:00", "13:00"]] }), /overlap/);
  assert.throws(() => cleanHours({}), /at least one day/);
  const made = createSchedule({ name: "Unit", tenant: "one.example.com", timezone: NY, hours: ALL }, "t"), times = dayTimes(made, tomorrow).map((slot) => slot.time);
  assert.equal(times.length, 14); assert.ok(times.includes("11:30")); assert.ok(!times.includes("12:00") && !times.includes("12:30"));
});
test("a time is booked once, and what is offered never says who has the others", () => {
  const made = createSchedule({ name: "Booking", tenant: "one.example.com", timezone: NY, hours: ALL }, "t"), slot = `${addDays(today, 3)}T10:00`;
  const who = { slot, name: "Ana Diaz", phone: "(555) 555-0100", reason: "Cough", callId: "c1" };
  assert.equal(book(made, { ...who, name: "" }).error, "name_missing"); assert.equal(book(made, { ...who, phone: "12" }).error, "phone_missing");
  const done = book(made, who); assert.equal(done.ok, true); assert.match(done.booked, /at 10:00 AM$/);
  const second = book(made, { ...who, name: "Luis", callId: "c2" }); assert.equal(second.error, "not_open"); assert.ok(second.openings.length); assert.doesNotMatch(JSON.stringify(second), /Ana|0100|Cough/);
  assert.ok(!openTimes(made, { date: addDays(today, 3), limit: 99 }).openings.some((row) => row.id === slot));
  assert.equal(book(made, { ...who, slot: `${addDays(today, 3)}T12:00` }).error, "not_open", "lunch"); assert.equal(book(made, { ...who, slot: `${addDays(today, 60)}T10:00` }).error, "not_open", "too far away"); assert.equal(book(made, { ...who, slot: `${addDays(today, -1)}T10:00` }).error, "not_open", "in the past");
  assert.equal(book(made, { ...who, slot: `${addDays(today, 4)}T10:00` }).ok, true); assert.equal(book(made, { ...who, slot: `${addDays(today, 5)}T10:00` }).error, "too_many_this_call");
  assert.doesNotMatch(JSON.stringify(listSchedules()), /Ana|0100|vcal_/);
});
test("an agent with a calendar passes every pretend call, and one without has no calendar in its script", () => {
  const plain = { name: "A", greeting: "Hello", instructions: "Help.", fallback: "100", transfers: [{ name: "Desk", number: "100" }] }, withOne = { ...plain, schedule: { id: "x", name: "Dr. Rivera", url: "https://mcp.example.com/schedule-agent" } };
  for (const input of [plain, withOne]) assert.deepEqual(testAgentCalls(input).filter((row) => !row.ok), []);
  assert.ok(testAgentCalls(withOne).some((row) => row.name === "Booking a time"));
  const bare = buildAgentScript(plain).script, { script } = buildAgentScript(withOne);
  assert.ok(!bare.includes("var calendarSecret") && !bare.includes("# Appointments")); assert.ok(script.includes(`var calendarSecret = "${CALENDAR_PLACEHOLDER}"`));
  assert.equal(readAgentScript(script).settings.schedule.name, "Dr. Rivera");
  assert.doesNotMatch(JSON.stringify(redactSensitive({ content: script.replace(CALENDAR_PLACEHOLDER, "vcal_" + "a1".repeat(32)) })), /a1a1a1/, "the key is hidden when a script is read back");
});

// ---- The real server ----
const dir = mkdtempSync(join(tmpdir(), "vodia-schedule-")), port = 39100 + (process.pid % 700), base = `http://127.0.0.1:${port}`, PASSWORD = "a long password", AI_KEY = "sk-proj-" + "Key1234567890abcdef".repeat(2), AUDIT = join(dir, "audit.jsonl");
const users = [{ usertype: "extensions", name: "100", alias: ["100"], displayname: "Desk" }, { usertype: "ivrnodes", name: "800", alias: ["800"], displayname: "Reception" }], scripts = {};
const pbx = createServer((req, res) => {
  const got = []; req.on("data", (part) => got.push(part)); req.on("end", () => {
    const path = decodeURIComponent(new URL(req.url, "http://pbx").pathname); res.setHeader("content-type", "application/json");
    if (path.endsWith("/one.example.com/users")) return res.end(JSON.stringify(users));
    const script = /^\/rest\/ivrnode\/(\d+)@one\.example\.com\/webtempl$/.exec(path);
    if (script && req.method === "POST") { scripts[script[1]] = JSON.parse(Buffer.concat(got).toString()).content; return res.end("{}"); }
    if (script) { if (!scripts[script[1]]) { res.statusCode = 404; return res.end("{}"); } return res.end(JSON.stringify({ content: scripts[script[1]] })); }
    res.end(JSON.stringify(path.endsWith("/domains") ? { 1: { name: "one.example.com" } } : {}));
  });
});
let env, server, admin, cookie, csrf, made, mine, key;
const cli = (...args) => execFileSync(process.execPath, ["auth-cli.js", ...args], { env: { ...env, VODIA_BOOTSTRAP_PASSWORD: PASSWORD }, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
const web = async (path, body) => { const reply = await fetch(base + "/setup-api" + path, { method: body ? "POST" : "GET", headers: { "content-type": "application/json", origin: base, cookie: cookie || "", "x-setup-csrf": csrf || "" }, ...(body ? { body: JSON.stringify(body) } : {}) }); return { status: reply.status, cookie: reply.headers.get("set-cookie") || "", ...(await reply.json()) }; };
const call = async (name, args) => {
  const reply = await fetch(base + "/mcp-admin", { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${admin}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }) });
  const raw = await reply.text(), result = JSON.parse(raw.startsWith("{") ? raw : raw.split("\n").find((item) => item.startsWith("data: ")).slice(6)).result;
  return { bad: Boolean(result.isError), text: result.content.map((item) => item.text).join("\n"), data: result.structuredContent?.data, raw: JSON.stringify(result) };
};
const own = async (path, body, who = mine, headers = {}) => { const reply = await fetch(base + "/schedule-api" + path, { method: body ? "POST" : "GET", headers: { "content-type": "application/json", origin: base, cookie: who?.cookie || "", "x-schedule-csrf": who?.csrf || "", ...headers }, ...(body ? { body: JSON.stringify(body) } : {}) }); return { status: reply.status, cookie: reply.headers.get("set-cookie") || "", ...(await reply.json()) }; };
const agent = async (path, body, bearer = key) => { const reply = await fetch(`${base}/schedule-agent/${path}`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${bearer}` }, body: JSON.stringify(body) }); return { status: reply.status, ...(await reply.json()) }; };
async function apply(tool, planned, args) {
  assert.equal(planned.bad, false, planned.text);
  const change = { change_id: planned.data.changeId, confirmation: planned.data.requiredConfirmation || planned.data.confirmationRequired };
  assert.match((await call(tool, change)).text, /approve/i);
  const item = (await web("/approvals")).waiting.at(-1); await web("/approvals/decide", { id: item.id, seal: item.seal, yes: true, proof: proof(PASSWORD) });
  let done; do { done = await call(tool, change); } while (/STILL APPLYING/.test(done.text)); return { item, done };
}
const openLink = async (link) => { const reply = await own("/open", { token: link.split("#")[1] }, null); const who = { cookie: reply.cookie.split(";")[0] }; who.csrf = (await own("/week", null, who)).csrf; return { reply, who }; };

test.before(async () => {
  await new Promise((done) => pbx.listen(0, "127.0.0.1", done));
  env = { PATH: process.env.PATH, PUBLIC_BASE_URL: base, PORT: String(port), DB_PATH: join(dir, "auth.db"), SESSION_SECRET: "x".repeat(40), ADMIN_TOKEN: "admin-token", MCP_BEARER_TOKEN: "local-token", VODIA_ADMIN_PROFILE: "operator", VODIA_AUDIT_LOG: AUDIT,
    VODIA_URL: `http://127.0.0.1:${pbx.address().port}`, VODIA_USER: "u", VODIA_PASS: "p", VODIA_PROVIDER_CONNECTION_STORE: join(dir, "p.enc"), VODIA_PROVIDER_CONNECTION_KEY_FILE: join(dir, "p.key"), VODIA_LEARNING_STORE: join(dir, "l.json"), VODIA_MSP_AUTHZ_DB: join(dir, "m.db") };
  server = spawn(process.execPath, ["http.js"], { env, stdio: "ignore" });
  for (let i = 0; ; i++) { try { if ((await fetch(`${base}/health`)).ok) break; } catch {} if (i > 100) throw new Error("server did not start"); await new Promise((done) => setTimeout(done, 100)); }
  admin = /"(?:token|pat|value)":\s*"([^"]+)"/.exec(cli("create-pat", "--user-id", JSON.parse(cli("create-admin", "--email", "owner@example.com", "--name", "Owner")).id, "--name", "t", "--scopes", "mcp:read,mcp:admin"))[1];
  assert.equal((await web("/schedules")).status, 401, "the list needs a sign-in");
  const signedIn = await signInWithCode(web, { email: "owner@example.com", password: PASSWORD }); cookie = signedIn.cookie.split(";")[0]; csrf = signedIn.csrf;
  await web("/changes", { on: true, proof: proof(PASSWORD) }); await web("/permissions", { name: "sensitive", on: true, proof: proof(PASSWORD) });
  await web("/ai-keys", { provider: "openai", key: AI_KEY });
});
test.after(() => { server.kill(); pbx.close(); rmSync(dir, { recursive: true, force: true }); });

test("the AI app plans a calendar, and it exists only after a person approves", async () => {
  const planned = await call("plan_schedule", { domain: "one.example.com", name: "Dr. Rivera", timezone: NY, hours: ALL, reason: "Bookings" });
  assert.equal((await web("/schedules")).schedules.length, 0);
  const { done } = await apply("apply_maintenance_change", planned); assert.match(done.text, /ready on one\.example\.com/);
  made = (await web("/schedules")).schedules[0]; assert.equal(made.name, "Dr. Rivera"); assert.equal(made.devices, 0);
  assert.equal((await call("plan_schedule", { domain: "one.example.com", name: "X", timezone: "Mars/Base", hours: ALL, reason: "test" })).bad, true);
});
test("the private link needs proof, works once, and opens one calendar without any other access", async () => {
  assert.equal((await web(`/schedules/${made.id}/link`, {})).reason, "confirm");
  const { link } = await web(`/schedules/${made.id}/link`, { proof: proof(PASSWORD) }), opened = await openLink(link); mine = opened.who;
  assert.match(opened.reply.cookie, /Path=\/schedule-api;.*HttpOnly; SameSite=Strict/); assert.equal((await own("/open", { token: link.split("#")[1] }, null)).status, 410);
  assert.equal((await own("/week", null, null)).status, 401);
  const kept = [cookie, csrf]; [cookie, csrf] = [mine.cookie, mine.csrf]; assert.equal((await web("/schedules")).status, 401); assert.equal((await web("/overview")).status, 401); [cookie, csrf] = kept;
  const page = await fetch(base + "/schedule"); assert.equal(page.status, 200); assert.match(page.headers.get("content-security-policy"), /script-src 'self'/);
});
test("a voice agent gets the calendar key only in the script sent to the PBX, and editing the agent keeps it", async () => {
  const input = { domain: "one.example.com", agent: "800", name: "Reception", company: "Rivera Clinic", greeting: "Hello", instructions: "Help callers.", fallback: "100", reason: "Bookings" };
  assert.match((await call("plan_voice_agent", { ...input, schedule: "Dr. Nobody" })).text, /There is no calendar/);
  const planned = await call("plan_voice_agent", { ...input, schedule: "dr. rivera" }), { item, done } = await apply("apply_vodia_change", planned);
  key = /var calendarSecret = "(vcal_[0-9a-f]{64})"/.exec(scripts["800"])?.[1]; assert.ok(key, "the key is in the script on the PBX"); assert.ok(scripts["800"].includes(AI_KEY));
  assert.match(JSON.stringify(item), /Dr\. Rivera's calendar/); for (const text of [planned.raw, done.raw, JSON.stringify(item)]) assert.ok(!text.includes(key), "the key is never shown");
  const read = await call("get_voice_agent", { domain: "one.example.com", agent: "800" }); assert.ok(!read.raw.includes(key)); assert.equal(read.data.ai.schedule.name, "Dr. Rivera");
  assert.equal((await call("test_voice_agent", { domain: "one.example.com", agent: "800" })).data.scriptIsCurrent, true);
  await apply("apply_vodia_change", await call("plan_voice_agent", { ...input, greeting: "Good morning" })); assert.ok(scripts["800"].includes("Good morning") && scripts["800"].includes(key), "still books after an edit");
});
test("busy times are not offered, booked ones show on the page, and both sides stay apart", async () => {
  const date = addDays(today, 2), id = `${date}T10:00`, day = (week) => week.days.find((row) => row.date === date), at = (week) => day(week).times.find((slot) => slot.id === id);
  assert.equal((await own("/busy", { id, busy: true }, { ...mine, csrf: "wrong" })).status, 403); assert.equal((await own("/busy", { id, busy: true }, mine, { origin: "https://evil.example" })).status, 403);
  assert.equal(at(await own("/busy", { id, busy: true })).state, "busy"); assert.equal((await agent("book", { slot: id, name: "Ana Diaz", phone: "5555550100", callid: "1" })).error, "not_open");
  assert.equal(at(await own("/busy", { id, busy: false })).state, "open");
  const both = await Promise.all(["Ana Diaz", "Luis Vega"].map((name, i) => agent("book", { slot: id, name, phone: "5555550100", reason: "Checkup", callid: `r${i}` }))); assert.equal(both.filter((row) => row.ok).length, 1, "two callers at once, one booking");
  const week = await own("/week"), booking = at(week).booking; assert.ok(booking.name); assert.equal((await own("/busy", { id, busy: true })).status, 409);
  const offered = await agent("openings", { date }); assert.ok(offered.openings.length && !JSON.stringify(offered).includes(booking.name)); assert.match(offered.businessHours, /Monday: 9:00 AM to 12:00 PM and 1:00 PM to 5:00 PM/);
  const off = await own("/day", { date, busy: true }); assert.ok(day(off).times.every((slot) => slot.state !== "open")); assert.equal(at(off).state, "booked", "a day off keeps the appointment"); assert.match((await agent("openings", { date })).note, /Nothing is open on/);
  assert.equal(at(await own("/cancel", { id: booking.id })).state, "open");
  assert.equal((await agent("openings", {}, "vcal_wrong")).status, 401);
  assert.equal((await call("get_schedule_openings", { domain: "one.example.com", schedule: "Dr. Rivera", date })).bad, false);
  assert.doesNotMatch(readFileSync(AUDIT, "utf8"), /Ana Diaz|Luis Vega|5555550100|vcal_/, "the log holds no caller and no key");
});
test("new hours count at once, and one calendar can't reach another", async () => {
  const closed = Object.fromEntries(Object.keys(ALL).map((name) => [name, name === "mon" ? [["08:00", "09:00"]] : []]));
  assert.equal((await own("/hours", { hours: { mon: [["9", "10"]] } })).status, 422); await own("/hours", { hours: closed });
  assert.ok((await agent("openings", {})).openings.every((row) => /^Monday.* at 8:(00|30) AM$/.test(row.say)));
  const other = (await web("/schedules", { name: "Dr. Chen", tenant: "one.example.com", timezone: NY, hours: ALL, slotMinutes: 30 })).schedules.find((row) => row.name === "Dr. Chen");
  assert.equal((await web("/schedules", { name: "Z", tenant: "nope.example.com", timezone: NY, hours: ALL })).status, 422);
  const second = (await openLink((await web(`/schedules/${other.id}/link`, { proof: proof(PASSWORD) })).link)).who;
  await agent("book", { slot: `${addDays(today, 1)}T09:00`, name: "x", phone: "1" }); assert.equal((await own("/week", null, second)).name, "Dr. Chen");
  await web(`/schedules/${other.id}/sign-out`, {}); assert.equal((await own("/week", null, second)).status, 401); assert.equal((await own("/week")).status, 200);
});
test("removing a calendar stops the agent's key and the person's page", async () => {
  assert.equal((await web(`/schedules/${made.id}/remove`, {})).reason, "confirm"); await web(`/schedules/${made.id}/remove`, { proof: proof(PASSWORD) });
  assert.equal((await agent("openings", {})).status, 401); assert.equal((await own("/week")).status, 401);
  const planned = await call("plan_voice_agent", { domain: "one.example.com", agent: "800", greeting: "Hello", instructions: "Help callers.", fallback: "100", reason: "Edit" }); assert.match(planned.text, /Dr\. Rivera was removed, so this agent will no longer book/);
});
