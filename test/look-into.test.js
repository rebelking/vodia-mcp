// Looking into a problem before the alert, what is normal, and the PBX itself. The history of extension 2039 is the
// one a real PBX gave on January 1, 2027: a phone that restarts at midnight every night. The address is an example.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:net";
import { createLookInto, lookInto, usualDrop } from "../look-into-v1.js";
import { createHealthWatch, healthIssues, knock, LIMITS, resetHealth, whyNoAnswer } from "../health-v1.js";
import { noteCause, resetPbxWatch, showAlso, troubleNow } from "../watch-v1.js";
import { createReminders, resetReminders } from "../reminders-v1.js";

const PHONE = (time, registered, port = 1) => ({ time, registered, ua: "Grandstream GRP2615PRO 1.0.15.23", adr: `tcp:203.0.113.80:${port}`, contact: '<sip:2039@192.168.0.139:1;transport=tcp>;reg-id=1;+sip.instance="<urn:uuid:00000000-0000-1000-8000-144CFF3A652C>"' });
const NIGHTS = [[1798092105, 1], [1798174865, 0], [1798174912, 1], [1798174913, 0], [1798174915, 1], [1798261266, 0], [1798261318, 1], [1798347664, 0], [1798347710, 1], [1798434066, 0], [1798434117, 1], [1798520465, 0], [1798520517, 1], [1798606865, 0], [1798606917, 1], [1798693266, 0], [1798693315, 1], [1798693317, 0], [1798693318, 1]].map(([at, on]) => PHONE(at, on === 1));
const TONIGHT = PHONE(1798779665, false), NOW = (1798779665 + 60) * 1000;
const event = (extra = {}) => ({ type: "trouble", id: "phone:a.com:2039|144CFF3A652C", kind: "phone", domain: "a.com", title: "Phone lost registration: extension 2039 (Grandstream GRP2615PRO)", detail: "It was registered before", account: "2039", ...extra });
const online = (user, ip, transport = "tcp") => ({ user, adr: `${transport}:${ip}:5060`, ua: "x" });
const reader = ({ history = {}, registered = [], trunks = [], uptime = 700000 } = {}) => async (operation, params) => {
  if (operation === "get_rest_system_status") return { version: "70.10", uptime };
  if (operation === "get_rest_user_account_reghist") { const rows = history[params.pathParams.account.split("@")[0]]; if (!rows) throw new Error("none"); return rows; }
  return operation.endsWith("trunks") ? trunks : registered;
};

test("the nightly restart of a real phone is known as normal, and anything else is not", () => {
  assert.deepEqual(usualDrop([...NIGHTS, TONIGHT], NOW), { nights: 7, longest: 52 });
  const noon = PHONE(1798779665 + 12 * 3600, false); assert.equal(usualDrop([...NIGHTS, PHONE(1798779717, true), noon], (noon.time + 60) * 1000), null, "another time of day");
  assert.equal(usualDrop([...NIGHTS.slice(0, 5), TONIGHT], NOW), null, "two nights are no habit"); assert.equal(usualDrop(NIGHTS, NOW), null, "it is not down");
  const week = PHONE(1798693318 + 8 * 86400 - 50, false); assert.equal(usualDrop([...NIGHTS, week], (week.time + 60) * 1000), null, "the habit ended a week ago"); assert.equal(usualDrop(null, NOW), null);
});
test("what is wrong with one phone", async () => {
  const day = [PHONE(1798779000, true), TONIGHT], say = async (tools, extra) => (await lookInto(event(extra), { now: () => NOW, ...tools }));
  assert.match((await say({ readPbx: reader({ history: { 2039: day }, registered: [online("2004", "203.0.113.80")] }) })).cause, /internet there works: extension 2004 is online from the same place/);
  assert.match((await say({ readPbx: reader({ history: { 2039: day }, registered: [online("2004", "198.51.100.1")] }) })).cause, /only phone at 203\.0\.113\.80, so it is the phone or the internet/);
  assert.match((await say({ readPbx: reader({ history: { 2039: day } }), blocked: (ip) => ip === "203.0.113.80" && { reason: "x" } })).cause, /PBX is blocking its address/);
  assert.match((await say({ readPbx: reader({ history: { 2039: day }, registered: [online("2039", "198.51.100.1")] }) })).cause, /still has another device signed in/);
  assert.match((await say({ readPbx: reader({ history: { 2039: day } }) }, { id: "phone:a.com:2039|Chrome/537.36 Macintosh/70.10" })).cause, /user portal in a web browser/);
  assert.match((await say({ readPbx: reader({ uptime: 120 }) })).cause, /PBX restarted 2 min ago/); assert.match((await say({ readPbx: async () => { throw new Error("x"); } })).cause, /Not clear yet/);
});
test("what is wrong with many phones, or with a trunk", async () => {
  const at = (ip, transport = "tcp") => [{ ...PHONE(1, false), adr: `${transport}:${ip}:1` }], group = (tools) => lookInto({ type: "trouble", id: "phones:a.com", kind: "phones", domain: "a.com", title: "3 phones lost registration", extensions: ["1", "2", "3"] }, tools).then((found) => found.cause);
  const one = { 1: at("192.0.2.1"), 2: at("192.0.2.1"), 3: at("192.0.2.1") }, apart = { 1: at("192.0.2.1", "tls"), 2: at("192.0.2.2", "tls"), 3: at("192.0.2.3", "tls") };
  assert.match(await group({ readPbx: reader({ history: one, registered: [online("9", "198.51.100.1")] }) }), /one place .* internet or the power there is down/); assert.match(await group({ readPbx: reader({ history: one, registered: [online("9", "192.0.2.1")] }) }), /part of that network/);
  assert.match(await group({ readPbx: reader({ history: apart, registered: [online("9", "198.51.100.1")] }) }), /all connect with TLS/); assert.match(await group({ readPbx: reader({ history: one }) }), /No phone of this tenant/);
  const trunk = async (status, others = []) => (await lookInto({ type: "trouble", id: "trunk:a.com:1", kind: "trunk", domain: "a.com", title: "Trunk One is down", account: "One", detail: `Status: ${status}` }, { readPbx: reader({ trunks: [{ name: "One", type: "register", status1: status }, ...others] }) })).cause;
  const good = { name: "Two", type: "register", status1: "200 Ok" }, bad = { ...good, status1: "408 Request Timeout" };
  assert.match(await trunk("403 Forbidden"), /refuses the login \(403\)/); assert.match(await trunk("408 Request Timeout", [good]), /does not answer, while the other trunk is fine/); assert.match(await trunk("408 Request Timeout", [bad]), /All trunks of this tenant are down together/); assert.match(await trunk("503 Service Unavailable"), /problem of its own \(503\)/);
});
function desk(tools = {}) { const sent = [], held = [], log = []; const look = createLookInto({ readPbx: reader({ history: { 2039: [...NIGHTS, TONIGHT] } }), now: () => NOW, send: (item) => sent.push(item), onHeld: (...args) => held.push(args), audit: (...args) => log.push(args), budgetMs: 200, ...tools }); return { look, sent, held, log }; }
test("the usual nightly restart raises no alert and no all-clear, but is written down", async () => {
  const { look, sent, held, log } = desk(); await look.handle(event()); assert.equal(sent.length, 0); assert.equal(held.length, 1); assert.equal(log[0][0], "alert_held"); assert.deepEqual(look.heldNow(), [event().id]);
  await look.handle(event({ type: "recovered" })); assert.equal(sent.length, 0); assert.deepEqual(look.heldNow(), []); await look.handle(event({ type: "recovered" })); assert.equal(sent.length, 1, "an ordinary all-clear still goes out"); look.stop();
});
test("a phone that does not come back from it does raise one", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] }); const { look, sent } = desk(); await look.handle(event()); t.mock.timers.tick(179_000); assert.equal(sent.length, 0); t.mock.timers.tick(2000); assert.equal(sent.length, 1);
  assert.match(sent[0].detail, /did not come back from its usual nightly restart\. It was always back within 1 min/); await look.handle(event({ type: "recovered" })); assert.equal(sent.length, 2, "and then also when it is back");
});
test("a phone on the must-stay-up list is never held, and a slow or broken look does not stop an alert", async () => {
  const must = desk({ mustStayUp: () => true }); await must.look.handle(event()); assert.match(must.sent[0].detail, /restarts at this time every night \(7 nights so far\)/);
  const slow = desk({ readPbx: () => new Promise(() => {}) }); await slow.look.handle(event()); assert.equal(slow.sent[0].detail, "It was registered before");
  const order = desk({ readPbx: reader({ history: { 2039: [TONIGHT] } }) }); order.look.handle(event()); await order.look.handle(event({ type: "recovered" })); assert.deepEqual(order.sent.map((item) => item.type), ["trouble", "recovered"]);
});

function health(answers, tools = {}) { resetHealth(); const events = [], records = [], clock = { at: NOW }; const box = { status: { version: "70.10", uptime: 1000, fsstat: "29%" }, license: { licensed: true }, error: null, ...answers }; const watch = createHealthWatch({ pbx: { host: "pbx.example.com", port: 446 }, now: () => clock.at, onEvent: (item) => events.push(item), onRecord: (item) => records.push(item), tryDoor: async () => "silent", readPbx: async (operation) => { if (box.error) throw new Error(box.error); return operation.endsWith("license") ? box.license : box.status; }, ...tools }); return { watch, events, records, box, clock }; }
test("a PBX that stops answering is an alert after three looks, with what it means, and an all-clear", async () => {
  const { watch, events, box } = health({}, { tryDoor: async (host) => host === "1.1.1.1" ? "open" : "silent" }); await watch.look(); box.error = "timeout"; await watch.look(); await watch.look(); assert.equal(events.length, 0, "two misses are not news"); await watch.look(); await watch.look();
  assert.equal(events.length, 1); assert.equal(events[0].title, "PBX not answering"); assert.match(events[0].detail, /Nothing at pbx\.example\.com answers on port 446/); showAlso(healthIssues); assert.equal(troubleNow().open.length, 1, "it is on the trouble card too");
  box.error = null; await watch.look(); assert.equal(events[1].type, "recovered"); assert.equal(events[1].title, "PBX answers again"); assert.equal(troubleNow().open.length, 0);
});
test("each way of not answering has its own advice", async () => {
  const say = (message, door) => whyNoAnswer(message, { host: "p", port: 446, tryDoor: async (host) => typeof door === "string" ? door : door[host] }).then((found) => found.detail);
  assert.match(await say("returned HTTP 401: x", "open"), /no longer accepts this server's username/); assert.match(await say("timeout", "open"), /port 446 is open/); assert.match(await say("x", "refused"), /service has stopped/); assert.match(await say("x", "no name"), /DNS/); assert.match(await say("x", "silent"), /MCP server has no internet/);
  const door = createServer().listen(0, "127.0.0.1"); await new Promise((done) => door.once("listening", done)); const { port } = door.address(); assert.equal(await knock("127.0.0.1", port), "open"); await new Promise((done) => door.close(done)); assert.equal(await knock("127.0.0.1", port), "refused");
});
test("a restart is told once, a full disk until there is room, and a license or certificate that runs out", async () => {
  const { watch, events, records, box, clock } = health({}, { certificates: async () => [{ host: "a.example.com", daysLeft: 6 }, { host: "b.example.com", daysLeft: 60 }] }); await watch.look();
  assert.equal(events.length, 1); assert.equal(events[0].title, "PBX certificate runs out soon"); assert.match(events[0].detail, /^a\.example\.com: 6 days left\. Automatic renewal/); events.length = 0; records.length = 0;
  box.status = { ...box.status, uptime: 45 }; await watch.look(); await watch.look(); assert.equal(events.length, 1); assert.equal(events[0].title, "PBX restarted"); assert.match(events[0].detail, /started again 1 min ago, after running for 17 min/); assert.deepEqual(records.map((item) => item.type), ["trouble", "recovered"], "it does not stay open"); events.length = 0;
  for (const full of ["86%", "84%", "83%", "60%"]) { box.status = { ...box.status, fsstat: full }; await watch.look(); } assert.deepEqual(events.map((item) => item.title), ["PBX disk is filling up", "PBX disk has room again"], "no back and forth around the limit"); events.length = 0;
  box.license = { licensed: false }; await watch.look(); box.license = { licensed: true }; await watch.look(); assert.deepEqual(events.map((item) => item.title), ["PBX license is not active", "PBX license is active again"]); assert.equal(LIMITS.certDays, 10); assert.ok(clock.at); resetHealth();
});
test("what was found out is on the trouble card", () => { resetPbxWatch(); noteCause("nothing", { cause: "x" }); assert.equal(troubleNow().open.length, 0); });
