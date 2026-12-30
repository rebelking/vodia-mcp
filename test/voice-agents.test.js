// Voice agents: the builder card's data, the script it writes, and the AI key filled in only on the way to the PBX.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { proof, signInWithCode } from "./second-factor-helper.js";
import { buildAgentScript, readAgentScript, keyInScript, KEY_PLACEHOLDER, normalizeAgentConfig } from "../voice-agents-v1.js";
import { checkOpenAiRoute } from "../voice-route-v1.js";

const dir = mkdtempSync(join(tmpdir(), "vodia-agent-")), port = 38100 + (process.pid % 800), base = `http://127.0.0.1:${port}`;
const PASSWORD = "a long password";
const OLD_KEY = "sk-proj-" + "OldKey1234567890abcdef".repeat(2), NEW_KEY = "sk-proj-" + "NewKey0987654321fedcba".repeat(2);
const users = [
  { usertype: "extensions", name: "100", alias: ["100"], displayname: "Front Desk" },
  { usertype: "extensions", name: "140", alias: ["140"], displayname: "Room Service" },
  { usertype: "hunts", name: "500", alias: ["500"], displayname: "Front Desk Group" },
  { usertype: "ivrnodes", name: "501", alias: ["501"], displayname: "Jarvis" },
];
const scripts = { "501": { content: `'use strict'\nvar secret = "${OLD_KEY}"\ncall.dial('openai')\n` } };
const posted = [];
const trunks = [{ id: "3", name: "Carrier", disabled: "false", registrar: "sip.example.net" }, { id: "5", name: "OpenAI", disabled: "false", proxy: "sip:sip.api.openai.com;transport=tls", registrar: "sip.api.openai.com" }];
const rule = (id, preference, trunk, pattern, dis = "false") => ({ id, preference, trunk, pattern, replacement: "", cmc: "", sf: "", dis });
const dialplan = { name: "Default", global: false, glob: "", dnc: true, starcodes: "", internal: true, dps: [rule("12", "5", "5", "openai"), rule("29", "10", "3", "*")] };
const pbx = createServer((req, res) => {
  const parts = []; req.on("data", (part) => parts.push(part)); req.on("end", () => {
    const at = new URL(req.url, "http://pbx"), path = decodeURIComponent(at.pathname);
    res.setHeader("content-type", "application/json");
    if (path === "/rest/domain/one.example.com/users") return res.end(JSON.stringify(users));
    if (path === "/rest/domain/one.example.com/domain_trunks" && req.method === "GET") return res.end(JSON.stringify(trunks));
    if (path === "/rest/domain/one.example.com/dialplans") return res.end(JSON.stringify([{ name: "Default", value: "1" }, { name: "Other", value: "2" }]));
    if (path === "/rest/domain/one.example.com/settings") return res.end(JSON.stringify({ default_dialplan: "1" }));
    if (path === "/rest/domain/one.example.com/edit_dialplan" && at.searchParams.get("dialplan") === "1") { if (req.method === "POST") Object.assign(dialplan, JSON.parse(Buffer.concat(parts).toString())); return res.end(JSON.stringify(dialplan)); }
    const script = /^\/rest\/ivrnode\/(\d+)@one\.example\.com\/webtempl$/.exec(path);
    if (script && req.method === "POST") { const body = JSON.parse(Buffer.concat(parts).toString()); posted.push({ agent: script[1], name: at.searchParams.get("name"), body }); scripts[script[1]] = { content: body.content }; return res.end("{}"); }
    if (script) { if (!scripts[script[1]]) { res.statusCode = 404; return res.end("{}"); } return res.end(JSON.stringify(scripts[script[1]])); }
    if (/^\/rest\/ivrnode\/\d+@one\.example\.com\/settings$/.test(path)) return res.end(JSON.stringify({ language: "en", timeout: "30" }));
    if (path === "/rest/domain/one.example.com/registrations") return res.end(JSON.stringify([{ id: 1, user: "100" }]));
    res.end(JSON.stringify(req.url.endsWith("/domains") ? { 1: { name: "one.example.com" } } : {}));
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
const waiting = async () => (await web("/approvals")).waiting;
const approve = (item) => web("/approvals/decide", { id: item.id, seal: item.seal, yes: true, proof: proof(PASSWORD) });

test.before(async () => {
  await new Promise((done) => pbx.listen(0, "127.0.0.1", done));
  env = { PATH: process.env.PATH, PUBLIC_BASE_URL: base, PORT: String(port), DB_PATH: join(dir, "auth.db"), SESSION_SECRET: "x".repeat(40), ADMIN_TOKEN: "admin-token", MCP_BEARER_TOKEN: "local-token",
    VODIA_ADMIN_PROFILE: "operator", VODIA_MCP_OPENAI_API: "http://127.0.0.1:9/v1",
    VODIA_URL: `http://127.0.0.1:${pbx.address().port}`, VODIA_USER: "u", VODIA_PASS: "p",
    VODIA_PROVIDER_CONNECTION_STORE: join(dir, "p.enc"), VODIA_PROVIDER_CONNECTION_KEY_FILE: join(dir, "p.key"), VODIA_LEARNING_STORE: join(dir, "l.json"), VODIA_MSP_AUTHZ_DB: join(dir, "m.db") };
  server = spawn(process.execPath, ["http.js"], { env, stdio: "ignore" });
  for (let i = 0; ; i++) { try { if ((await fetch(`${base}/health`)).ok) break; } catch {} if (i > 100) throw new Error("server did not start"); await new Promise((done) => setTimeout(done, 100)); }
  admin = /"(?:token|pat|value)":\s*"([^"]+)"/.exec(cli("create-pat", "--user-id", JSON.parse(cli("create-admin", "--email", "owner@example.com", "--name", "Owner")).id, "--name", "t", "--scopes", "mcp:read,mcp:admin"))[1];
  const signedIn = await signInWithCode(web, { email: "owner@example.com", password: PASSWORD });
  cookie = signedIn.cookie.split(";")[0]; csrf = signedIn.csrf;
  assert.equal((await web("/changes", { on: true, proof: proof(PASSWORD) })).changes, true);
  assert.equal((await web("/permissions", { name: "sensitive", on: true, proof: proof(PASSWORD) })).ok, true);
});
test.after(() => { server.kill(); pbx.close(); rmSync(dir, { recursive: true, force: true }); });



async function approveAndApply(made) {
  const change = { change_id: made.data.changeId, confirmation: made.data.confirmationRequired };
  const first = await call("apply_vodia_change", change);
  assert.match(first.text, /approve/i);
  const item = (await waiting()).at(-1);
  assert.ok(item, "an approval is waiting");
  await approve(item);
  return { item, done: await call("apply_vodia_change", change) };
}
const hotel = { name: "Maple Concierge", company: "Grand Maple", greeting: "Thank you for calling the Grand Maple Hotel.", instructions: "You are the receptionist for the Grand Maple Hotel.", transfers: [{ name: "Front desk", number: "500" }, { name: "Room service", number: "140" }], fallback: "500", details: ["name", "room number"] };

test("the script is valid JavaScript, keeps Vodia's template shape and reads back", () => {
  const { script, config } = buildAgentScript(hotel);
  assert.doesNotThrow(() => new Function("call", "system", "Websocket", script));
  assert.ok(script.includes(`var secret = "${KEY_PLACEHOLDER}"`));
  assert.match(script, /realtime\.call\.incoming/); assert.match(script, /call\.dial\(agent\.dial\)/);
  assert.match(script, /"voice": "marin"/);
  const back = readAgentScript(script);
  assert.equal(back.madeByBuilder, true); assert.deepEqual(back.settings.transfers, config.transfers); assert.equal(back.settings.greeting, hotel.greeting);
  assert.equal(keyInScript(script.replace(KEY_PLACEHOLDER, NEW_KEY)), NEW_KEY);
});

test("bad choices are refused in plain words", () => {
  assert.throws(() => normalizeAgentConfig({ ...hotel, greeting: "" }), /greeting/);
  assert.throws(() => normalizeAgentConfig({ ...hotel, transfers: [{ name: "", number: "500" }] }), /name/);
  assert.throws(() => normalizeAgentConfig({ ...hotel, webhook: "http://plain.example.com" }), /https/);
  assert.throws(() => normalizeAgentConfig({ ...hotel, provider: "gemini" }), /Only OpenAI/);
});

test("an older script made from Vodia's template is read as well as it can be", () => {
  const old = `var texts = {\n  initial: {\n    en: "Hello there."\n  }\n}\nvar timer = setTimeout(function() {\n  call.transfer('5000')\n}, 30000)\nbody: JSON.stringify({ model: "gpt-realtime" })\n"instructions": "Be nice. Here is a map of words to numbers: { Support: 5000}. Go."\nurl: 'https://api.openai.com/v1'\ncall.dial('openai')`;
  const read = readAgentScript(old).settings;
  assert.equal(read.greeting, "Hello there."); assert.equal(read.fallback, "5000"); assert.equal(read.fallbackSeconds, 30);
  assert.deepEqual(read.transfers, [{ name: "Support", number: "5000" }]); assert.equal(read.provider, "openai");
});

test("the builder card gets the templates, business starting points and the tenant's real extensions", async () => {
  const shown = await call("show_voice_agent_builder", { domain: "one.example.com" });
  assert.equal(shown.bad, false, shown.text);
  assert.ok(shown.data.templates.some((t) => t.name === "AI Voice Agent" && t.ready));
  assert.ok(shown.data.presets.some((p) => p.id === "hotel"));
  assert.ok(shown.data.accounts.some((row) => row.number === "500" && row.name === "Front Desk Group"));
  assert.deepEqual(shown.data.agents.map((row) => row.number), ["501"]);
  assert.equal(shown.data.suggestedNumber, "800");
  assert.equal(shown.data.keys.openai.saved, false);
  assert.equal(JSON.stringify(shown.data).includes(OLD_KEY), false);
});

test("a script can't be planned for an agent that doesn't exist, or with a missing key", async () => {
  let made = await call("plan_voice_agent", { domain: "one.example.com", agent: "800", ...hotel, reason: "test" });
  assert.ok(made.bad); assert.match(made.text, /does not exist/);
  made = await call("plan_voice_agent", { domain: "one.example.com", agent: "501", ...hotel, reason: "test" });
  assert.ok(made.bad); assert.match(made.text, /No OpenAI key is saved/);
  made = await call("plan_voice_agent", { domain: "one.example.com", agent: "501", ...hotel, transfers: [{ name: "Nowhere", number: "999" }], key_from: "501", reason: "test" });
  assert.ok(made.bad); assert.match(made.text, /not an account/);
});

test("a key saved on the setup page goes into the script only when it is sent, and is never shown", async () => {
  const bad = await web("/ai-keys", { provider: "openai", key: "not a key" });
  assert.equal(bad.status, 422);
  const saved = await web("/ai-keys", { provider: "openai", key: NEW_KEY });
  assert.equal(saved.keys.openai.saved, true); assert.equal(saved.keys.openai.endsWith, NEW_KEY.slice(-4));
  assert.equal(JSON.stringify(saved).includes(NEW_KEY), false, "the setup page never shows the key back");
  const made = await call("plan_voice_agent", { domain: "one.example.com", agent: "501", ...hotel, reason: "test" });
  assert.equal(made.bad, false, made.text);
  assert.equal(JSON.stringify(made).includes(NEW_KEY), false);
  const { item, done } = await approveAndApply(made);
  assert.equal(JSON.stringify(item).includes(NEW_KEY), false, "the approval page doesn't show the key");
  assert.equal(done.bad, false, done.text);
  assert.equal(JSON.stringify(done).includes(NEW_KEY), false, "the result doesn't show the key");
  const sent = posted.at(-1);
  assert.equal(sent.name, "ivrnode.js");
  assert.ok(sent.body.content.includes(`var secret = "${NEW_KEY}"`), "the PBX got the real key");
  assert.equal(sent.body.content.includes(KEY_PLACEHOLDER), false);
  const read = await call("get_voice_agent", { domain: "one.example.com", agent: "501" });
  assert.equal(read.bad, false, read.text);
  assert.equal(read.data.madeByBuilder, true); assert.equal(read.data.scriptHasKey, true); assert.equal(read.data.ai.name, "Maple Concierge");
  assert.equal(JSON.stringify(read).includes(NEW_KEY), false);
  await web("/ai-keys/remove", { provider: "openai" });
});

test("a new agent can reuse another agent's key without anyone seeing it", async () => {
  users.push({ usertype: "ivrnodes", name: "800", alias: ["800"], displayname: "New agent" });
  scripts["501"] = { content: `var secret = "${OLD_KEY}"` };
  const made = await call("plan_voice_agent", { domain: "one.example.com", agent: "800", ...hotel, key_from: "501", reason: "test" });
  assert.equal(made.bad, false, made.text);
  const { done } = await approveAndApply(made);
  assert.equal(done.bad, false, done.text);
  assert.equal(JSON.stringify(done).includes(OLD_KEY), false);
  assert.ok(posted.at(-1).body.content.includes(`var secret = "${OLD_KEY}"`));
});

test("planning and test_voice_agent say how the test calls went, without running or showing the PBX's script", async () => {
  const D = { domain: "one.example.com" };
  const made = await call("plan_voice_agent", { ...D, agent: "800", ...hotel, fallback: "140", key_from: "501", reason: "test" });
  assert.equal(made.bad, false, made.text);
  assert.match(made.text, /All \d+ test calls passed/); assert.match(made.text, /No phone is registered right now on 140, and 140 is the fallback/);
  assert.deepEqual(made.data.phonesOffline, ["140"], "the ring group 500 is not a phone");
  const good = await call("test_voice_agent", { ...D, agent: "800" });
  assert.equal(good.bad, false, good.text); assert.equal(good.data.scriptIsCurrent, true, good.text); assert.deepEqual(good.data.mistakes, []);
  assert.ok(good.data.testCalls.length > 9 && good.data.testCalls.every((row) => row.ok));
  assert.equal(JSON.stringify(good).includes(OLD_KEY), false);
  const kept = scripts["800"].content;
  scripts["800"] = { content: kept + "\nglobalThis.process && process.exit(1)\nthrow new Error('ran')\n" };
  const edited = await call("test_voice_agent", { ...D, agent: "800" });
  assert.equal(edited.bad, false, edited.text); assert.equal(edited.data.scriptIsCurrent, false); assert.match(edited.text, /edited by hand/);
  scripts["800"] = { content: kept };
  const other = await call("test_voice_agent", { ...D, agent: "501" });
  assert.equal(other.bad, false, other.text); assert.equal(other.data.testCalls, null); assert.match(other.text, /wasn't made with the builder/);
  assert.equal(good.data.openaiAccess.status, "unknown", "no OpenAI in this test"); assert.equal(good.data.openaiAccess.text.includes(OLD_KEY), false);
  const phone = await call("test_voice_agent", { ...D, agent: "140" });
  assert.match(phone.text, /140@one\.example\.com is an extension.*not a voice agent/); assert.doesNotMatch(phone.text, /keypad/); assert.equal(phone.data.accountType, "extensions");
  assert.match((await call("get_voice_agent", { ...D, agent: "140" })).text, /is an extension/);
  assert.match((await call("test_voice_agent", { ...D, agent: "998" })).text, /no active account 998/);
});

test("the route check finds a trunk that is off, a catch-all that comes first, and a missing rule, with a fix that works", () => {
  const check = (dps, list = trunks) => checkOpenAiRoute({ domain: "a.com", trunks: list, plan: { id: "1", name: "Default", data: { ...dialplan, dps } } });
  const fixed = (route) => check(route.problems[0].fix.arguments.changes.dps);
  assert.equal(check([rule("12", "5", "5", "openai"), rule("29", "10", "3", "*")]).status, "ok");
  // As found on a real tenant: the catch-all to the carrier took the call.
  const order = check([rule("9", "20", "+", "119"), rule("12", "30", "5", "openai"), rule("29", "10", "3", "*")]);
  assert.deepEqual(order.problems.map((row) => row.code), ["rule-order"]); assert.match(order.summary, /"\*" to Carrier \(preference 10\)/);
  const dps = order.problems[0].fix.arguments.changes.dps;
  assert.deepEqual(dps.map((row) => [row.id, row.preference]), [["9", "20"], ["12", "5"], ["29", "10"]]); assert.equal(fixed(order).status, "ok");
  // No room before it: the others move up together and keep their order.
  const tight = check([rule("12", "3", "5", "openai"), rule("29", "0", "3", "*"), rule("30", "1", "3", "9*")]);
  assert.equal(fixed(tight).status, "ok"); assert.deepEqual(tight.problems[0].fix.arguments.changes.dps.map((row) => row.preference), ["5", "10", "11"]);
  assert.equal(check([rule("12", "10", "5", "openai"), rule("29", "10", "3", "*")]).problems[0].code, "rule-order");   // a tie is not safe
  const none = check([rule("29", "10", "3", "*")]);
  assert.equal(none.problems[0].code, "no-rule"); assert.equal(fixed(none).status, "ok");
  const off = check([rule("12", "30", "5", "openai", "true"), rule("29", "10", "3", "*")]);
  assert.equal(off.problems[0].code, "rule-off"); assert.equal(fixed(off).status, "ok"); assert.equal(off.problems[0].fix.arguments.changes.dps.length, 2);
  assert.equal(check([rule("12", "30", "5", "openai"), rule("29", "10", "3", "9*")]).status, "ok");                   // 9* doesn't take "openai"
  const offTrunk = check([rule("12", "5", "5", "openai")], [{ ...trunks[1], disabled: "true" }]);
  assert.deepEqual(offTrunk.problems[0].fix, { tool: "plan_set_sip_trunk_enabled", arguments: { domain: "a.com", trunk_id: "5", enabled: true, reason: "Voice agents need the OpenAI trunk OpenAI" } });
  assert.equal(check([], [trunks[0]]).problems[0].code, "no-trunk");
  assert.equal(checkOpenAiRoute({ domain: "a.com", trunks, plan: null }).status, "unknown");
  assert.equal(checkOpenAiRoute({ domain: "a.com", trunks: null, plan: null }).status, "unknown");
});

test("the builder, the plan and the check all say when an agent can't reach OpenAI, and the offered fix clears it", async () => {
  const D = { domain: "one.example.com" };
  assert.equal((await call("show_voice_agent_builder", D)).data.openaiRoute.status, "ok");
  dialplan.dps = [rule("12", "30", "5", "openai"), rule("29", "10", "3", "*")]; trunks[1].disabled = "true";
  const shown = await call("show_voice_agent_builder", D);
  assert.deepEqual(shown.data.openaiRoute.problems.map((row) => row.code), ["trunk-off", "rule-order"]); assert.match(shown.text, /CAN'T REACH OPENAI YET/);
  const planned = await call("plan_voice_agent", { ...D, agent: "800", ...hotel, key_from: "501", reason: "test" });
  assert.equal(planned.bad, false, planned.text); assert.match(planned.text, /turned off/); assert.match(planned.text, /takes the call/);
  trunks[1].disabled = "false";
  const checked = await call("check_voice_agent_route", { ...D, agent: "800" });
  assert.equal(checked.bad, false, checked.text);
  const { tool, arguments: args } = checked.data.openaiRoute.problems[0].fix;
  const made = await call(tool, args); assert.equal(made.bad, false, made.text);
  const { done } = await approveAndApply(made); assert.equal(done.bad, false, done.text);
  assert.equal((await call("check_voice_agent_route", { ...D, agent: "800" })).data.openaiRoute.status, "ok");
  assert.equal(dialplan.dps.find((row) => row.id === "29").preference, "10");
});

// Runs a built script against a pretend PBX and OpenAI, and gives back what it did.
function runScript(input = {}) {
  const seen = { log: [], transfers: [], hangups: 0, dialled: [], requests: [], sent: [], timers: [], sockets: [] };
  const { script } = buildAgentScript({ greeting: "Hello", instructions: "Help", fallback: "100", transfers: [{ name: "Front desk", number: "140" }], ...input });
  let hook; const later = (fn, ms) => { const timer = { fn, ms, on: true }; seen.timers.push(timer); return timer; };
  const call = { callid: "1", http: (fn) => { hook = fn; }, dial: (name) => seen.dialled.push(name), transfer: (to) => seen.transfers.push(to), hangup: () => { seen.hangups += 1; } };
  class Websocket { constructor(url) { this.url = url; this.on_ = {}; seen.sockets.push(this); } header() {} on(name, fn) { this.on_[name] = fn; } send(text) { seen.sent.push(JSON.parse(text)); } connect() {} }
  new Function("call", "system", "Websocket", "setTimeout", "clearTimeout", "console", script)(call, { http: (request) => seen.requests.push(request) }, Websocket, later, (timer) => { if (timer) timer.on = false; }, { log: (text) => seen.log.push(String(text)) });
  const event = (body) => hook({ body: JSON.stringify(body) });
  return { seen, ring: () => event({ type: "realtime.call.incoming", data: { call_id: "rtc_1" } }), say: (evt) => seen.sockets[0].on_.message(JSON.stringify(evt)), fire: () => seen.timers.filter((timer) => timer.on && timer.ms < 60_000).forEach((timer) => { timer.on = false; timer.fn(); }) };
}

test("a caller always reaches a person when OpenAI can't take the call", () => {
  const silent = runScript({ fallback_seconds: 30 });                       // no webhook at all
  assert.ok(silent.seen.timers[0].ms <= 12_000); silent.fire(); assert.deepEqual(silent.seen.transfers, ["100"]);
  silent.ring(); assert.equal(silent.seen.requests.length, 0);              // too late: the caller is already with a person

  const refused = runScript(); refused.ring(); refused.seen.requests[0].callback(401, '{"error":"bad key"}');
  assert.deepEqual(refused.seen.transfers, ["100"]); assert.equal(refused.seen.sockets.length, 0); assert.match(refused.seen.log.join(), /refused the call, 401/);
  refused.fire(); assert.equal(refused.seen.transfers.length, 1);

  const closed = runScript(); closed.ring(); closed.seen.requests[0].callback(200, ""); closed.seen.sockets[0].on_.close();
  assert.deepEqual(closed.seen.transfers, ["100"]);

  const broke = runScript(); broke.ring(); broke.seen.requests[0].callback(200, ""); broke.seen.sockets[0].on_.open();
  broke.say({ type: "response.done", response: { status: "failed", status_details: { error: { code: "insufficient_quota" } } } });
  assert.deepEqual(broke.seen.transfers, ["100"]); assert.match(broke.seen.log.join(), /insufficient_quota/);
});

test("a working call is taken once, answered, and transferred once", () => {
  const ok = runScript(); ok.ring(); ok.ring();
  assert.equal(ok.seen.requests.length, 1); assert.equal(JSON.parse(ok.seen.requests[0].body).model, "gpt-realtime-2.1");
  ok.seen.requests[0].callback(200, ""); ok.seen.sockets[0].on_.open(); ok.fire(); assert.deepEqual(ok.seen.transfers, []);
  ok.say({ type: "response.done", response: { status: "completed" } }); ok.say({ type: "response.done", response: { status: "failed" } }); assert.deepEqual(ok.seen.transfers, []);
  const move = { type: "response.output_item.done", item: { type: "function_call", name: "transfer_call", call_id: "c", arguments: '{"destination":"Front desk"}' } };
  ok.say(move); ok.say(move); assert.deepEqual(ok.seen.transfers, [], "the caller hears the sentence first");
  ok.fire(); ok.seen.sockets[0].on_.close(); ok.fire(); assert.deepEqual(ok.seen.transfers, ["140"]);
});

test("models OpenAI is turning off are replaced", () => {
  const made = (model) => normalizeAgentConfig({ greeting: "Hi", instructions: "Help", model }).model;
  assert.equal(made("gpt-realtime"), "gpt-realtime-2.1"); assert.equal(made("gpt-realtime-mini"), "gpt-realtime-2.1-mini"); assert.equal(made(), "gpt-realtime-2.1"); assert.equal(made("gpt-realtime-2.1-mini"), "gpt-realtime-2.1-mini");
});
