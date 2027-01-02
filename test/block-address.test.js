// Blocking an address: never one that is in use, never when the PBX could not be read, and never trusting that it worked.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { createBlocker, readTarget } from "../block-address-v1.js";
import { createSecurityWatch, resetSecurityWatch } from "../security-watch-v1.js";
import { proof, signInWithCode } from "./second-factor-helper.js";

const BAD = "198.51.100.7", PHONE = "203.0.113.80", WEB = "203.0.113.90", TRUNKED = "192.0.2.9";
// Rows as a real PBX gave them on January 1, 2027, with example addresses. mode: how the PBX takes a new entry.
function pretend(mode = "good") {
  const state = { mode, asked: [], fail: "", next: 10, regs: [{ user: "2004", adr: `tls:${PHONE}:11824` }], list: [
    { adr: "192.0.2.0", port: 0, mask: 24, type: "udp", duration: 0, enabled: true, comment: "Trunk Carrier" }, { adr: "203.0.113.81", port: 34752, mask: 48, type: "tcp", duration: 3325, enabled: true, comment: "REGISTER 2039@a.com Grandstream GRP2615PRO" },
    { adr: BAD, port: 443, mask: 32, type: "http", duration: 12, enabled: false, comment: "Connection" }, { adr: "111.203.162.134", mask: 32, type: "manual", comment: "Fanvil", enabled: true, id: 4 }, { adr: "13.52.240.58", mask: 32, type: "manual", comment: "", enabled: false, id: 2 }, { adr: "45.0.0.0", mask: 24, type: "manual", comment: "range", enabled: false, id: 3 }] };
  state.add = (body) => { state.asked.push(body); if (state.mode === "lost") return; const allow = state.mode === "allows" || state.mode === "stuck" ? true : String(body.type) === "true"; state.list.push({ adr: body.ip, mask: Number(body.netmask), type: "manual", comment: body.comment, enabled: allow, id: state.next++ }); };
  state.remove = (id) => { state.asked.push({ removed: String(id) }); if (state.mode !== "stuck") state.list = state.list.filter((row) => String(row.id) !== String(id)); };
  state.read = (operation) => { if (state.fail && operation.includes(state.fail)) throw new Error("HTTP 500"); return operation.endsWith("access") ? state.list : operation.endsWith("domains") ? { 1: { name: "a.com" } } : operation.endsWith("weblogin") ? [{ address: `${WEB}:5000`, account: "admin", stamp: 1, success: true }, { address: `${BAD}:1`, account: "admin", stamp: 1, success: false }] : state.regs; };
  return state;
}
const make = (mode, extra = {}) => { const pbx = pretend(mode); return { pbx, desk: createBlocker({ read: async (operation) => pbx.read(operation), writes: { add: async (body) => pbx.add(body), remove: async (id) => pbx.remove(id) }, hosts: ["pbx.example"], resolve: async () => ["198.51.100.1"], ...extra }) }; };
const hand = (pbx, ip) => pbx.list.filter((row) => row.type === "manual" && row.adr === ip);

test("a stranger is blocked as one address, and the block comes off again", async () => {
  const { pbx, desk } = make(); assert.deepEqual(await desk.check([BAD]), [{ ip: BAD, state: "free" }]); assert.equal(pbx.asked.length, 0, "checking changes nothing");
  const [done] = await desk.block([BAD], "keeps <b>coming</b>; back"); assert.equal(done.state, "blocked"); assert.deepEqual(pbx.asked, [{ ip: BAD, netmask: "32", type: "false", comment: "Blocked with Vodia MCP: keeps b coming /b back" }]); assert.equal(hand(pbx, BAD)[0].enabled, false);
  assert.equal((await desk.block([BAD]))[0].state, "already"); assert.equal(pbx.asked.length, 1); assert.equal((await desk.unblock(BAD)).state, "unblocked"); assert.equal(hand(pbx, BAD).length, 0);
});
test("whoever uses this PBX is never blocked", async () => {
  const { pbx, desk } = make("good", { usedBy: (ip) => ip === "198.51.100.50" ? "extension 2007 on a.com, last seen there 2026-12-20" : "" });
  const why = Object.fromEntries((await desk.block([PHONE, "203.0.113.81", WEB, TRUNKED, "111.203.162.134", "198.51.100.1", "198.51.100.50"])).map((row) => { assert.equal(row.state, "used", row.ip); return [row.ip, row.why]; }));
  assert.match(why[PHONE], /extension 2004 on a\.com/); assert.match(why["203.0.113.81"], /REGISTER 2039/); assert.match(why[WEB], /web sign-in admin/); assert.match(why[TRUNKED], /trunk Carrier/); assert.match(why["111.203.162.134"], /allowed by hand/); assert.match(why["198.51.100.1"], /this Vodia MCP server/); assert.match(why["198.51.100.50"], /last seen there/); assert.equal(pbx.asked.length, 0);
  assert.equal((await desk.check([BAD]))[0].state, "free"); pbx.regs.push({ user: "2010", adr: `udp:${BAD}:5060` }); assert.equal((await desk.block([BAD]))[0].state, "used", "a phone that came since the plan"); assert.equal(pbx.asked.length, 0);
});
test("when the PBX can't be read, nothing is blocked", async () => { for (const part of ["access", "domains", "weblogin", "registrations"]) { const { pbx, desk } = make(); pbx.fail = part; await assert.rejects(desk.block([BAD]), /Nothing was blocked/, part); assert.equal(pbx.asked.length, 0); } });
test("it is not taken for done: an allowed entry is taken off at once, and a lost one is told", async () => {
  const wrong = make("allows"), out = await wrong.desk.block([BAD, "198.51.100.8"]); assert.match(out[0].why, /saved it as an allowed address, so it was taken off again/); assert.equal(hand(wrong.pbx, BAD).length, 0); assert.match(out[1].why, /not tried/); assert.equal(wrong.pbx.asked.filter((row) => row.ip).length, 1);
  assert.match((await make("stuck").desk.block([BAD]))[0].why, /ALLOWED address and it could not be taken off/); assert.match((await make("lost").desk.block([BAD]))[0].why, /did not put it on the list/);
});
test("only single public IPv4 addresses, and only real blocks come off", async () => {
  for (const [text, says] of [["10.0.0.5", /private/], ["192.168.1.1", /private/], ["100.64.0.9", /private/], ["224.0.0.1", /special/], ["198.51.100.0/24", /range/], ["0.0.0.0/0", /range/], ["2001:db8::1", /IPv6/], ["nope", /not an IP/], ["", /not an IP/]]) assert.throws(() => readTarget(text), says, text); assert.equal(readTarget(`${BAD}/32`), BAD);
  const { pbx, desk } = make(); for (const [ip, says] of [["111.203.162.134", /not blocked by hand/], ["45.0.0.9", /inside a blocked range/], [BAD, /by the PBX itself/], ["198.51.100.8", /not blocked by hand/]]) await assert.rejects(desk.unblock(ip), says); assert.equal(pbx.asked.length, 0); await assert.rejects(desk.check(Array.from({ length: 21 }, (_, i) => `198.51.100.${i + 1}`)), /At most 20/);
});
test("a phone that is off tonight is still known for 30 days", () => {
  const clock = { at: Date.parse("2027-01-01T12:00:00Z") }, watch = createSecurityWatch({ db: new DatabaseSync(":memory:"), now: () => clock.at }); watch.sawDevices("a.com", [{ user: "2007", adr: `udp:${BAD}:5060`, ua: "Yealink" }]); watch.sawDevices("a.com", []);
  clock.at += 20 * 86_400_000; assert.match(watch.usedBy(BAD), /extension 2007 on a\.com, last seen there 2027-01-01/); clock.at += 11 * 86_400_000; assert.equal(watch.usedBy(BAD), ""); resetSecurityWatch();
});

// The whole way: a pretend PBX, the server, the AI tools with their approval, and the page.
const dir = mkdtempSync(join(tmpdir(), "vodia-block-")), port = 8000 + (process.pid % 900), base = `http://127.0.0.1:${port}`, PASSWORD = "a long password", state = pretend(); let server, admin, cookie, csrf, env;
const pbx = createServer((req, res) => { const parts = []; req.on("data", (part) => parts.push(part)); req.on("end", () => {
  const url = new URL(req.url, "http://pbx"), path = url.pathname, send = (data) => { res.setHeader("content-type", "application/json"); res.end(JSON.stringify(data)); };
  if (path === "/rest/system/access") { if (req.method === "POST") { state.add(JSON.parse(Buffer.concat(parts))); return send(true); } if (req.method === "DELETE") { state.remove(url.searchParams.get("id")); return send(true); } return send(url.searchParams.get("type") ? { page: 1, size: 1, total: 0, content: [] } : state.list); }
  if (path === "/rest/system/domains") return send({ 1: { name: "a.com", country: "1" } }); if (path === "/rest/system/weblogin") return send(state.read("weblogin")); if (path.endsWith("/registrations")) return send(state.regs); send({});
}); });
const web = async (path, body) => { const reply = await fetch(base + "/setup-api" + path, { method: body ? "POST" : "GET", headers: { "content-type": "application/json", origin: base, cookie: cookie || "", "x-setup-csrf": csrf || "" }, ...(body ? { body: JSON.stringify(body) } : {}) }); return { status: reply.status, cookie: reply.headers.get("set-cookie") || "", ...(await reply.json()) }; };
const call = async (name, args) => { const reply = await fetch(base + "/mcp-admin", { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${admin}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }) }); const raw = await reply.text(), result = JSON.parse(raw.startsWith("{") ? raw : raw.split("\n").find((line) => line.startsWith("data: ")).slice(6)).result; return { bad: Boolean(result.isError), text: result.content.map((item) => item.text).join("\n"), data: result.structuredContent?.data }; };
test.before(async () => {
  await new Promise((done) => pbx.listen(0, "127.0.0.1", done));
  env = { PATH: process.env.PATH, PUBLIC_BASE_URL: base, PORT: String(port), DB_PATH: join(dir, "auth.db"), SESSION_SECRET: "x".repeat(40), ADMIN_TOKEN: "admin-token", MCP_BEARER_TOKEN: "local-token", VODIA_ADMIN_PROFILE: "full", VODIA_GEO: "off", VODIA_THREATS: "off", VODIA_SECURITY_EVERY_MS: "300", VODIA_URL: `http://127.0.0.1:${pbx.address().port}`, VODIA_USER: "u", VODIA_PASS: "p", VODIA_PROVIDER_CONNECTION_STORE: join(dir, "p.enc"), VODIA_PROVIDER_CONNECTION_KEY_FILE: join(dir, "p.key"), VODIA_LEARNING_STORE: join(dir, "l.json"), VODIA_MSP_AUTHZ_DB: join(dir, "m.db"), VODIA_AUDIT_LOG: join(dir, "audit.jsonl") };
  writeFileSync(env.VODIA_AUDIT_LOG, ""); server = spawn(process.execPath, ["http.js"], { env, stdio: "ignore" }); for (let i = 0; i < 150; i += 1) { try { if ((await fetch(`${base}/health`)).ok) break; } catch {} await new Promise((done) => setTimeout(done, 200)); }
  const cli = (...args) => execFileSync(process.execPath, ["auth-cli.js", ...args], { env: { ...env, VODIA_BOOTSTRAP_PASSWORD: PASSWORD } }).toString();
  admin = /"(?:token|pat|value)":\s*"([^"]+)"/.exec(cli("create-pat", "--user-id", JSON.parse(cli("create-admin", "--email", "owner@example.com", "--name", "Owner")).id, "--name", "t", "--scopes", "mcp:read,mcp:admin"))[1];
  const signedIn = await signInWithCode(web, { email: "owner@example.com", password: PASSWORD }); cookie = signedIn.cookie.split(";")[0]; csrf = signedIn.csrf;
});
test.after(async () => { pbx.close(); if (server.exitCode === null) { const gone = new Promise((done) => server.once("exit", done)); server.kill(); await gone; } rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); });

test("on the page: with proof, and only strangers", async () => {
  assert.notEqual((await web("/security/block", { ip: BAD })).status, 200, "it needs a passkey or password"); assert.equal(hand(state, BAD).length, 0);
  const no = await web("/security/block", { ip: PHONE, proof: proof(PASSWORD) }); assert.equal(no.status, 422); assert.match(no.error, /in use by extension 2004/); assert.equal((await web("/security/block", { ip: "10.1.1.1", proof: proof(PASSWORD) })).status, 422);
  const shut = await web("/security/block", { ip: BAD, proof: proof(PASSWORD) }); assert.equal(shut.status, 409); assert.match(shut.error, /Changes are turned off/); assert.equal(hand(state, BAD).length, 0); await web("/changes", { on: true, proof: proof(PASSWORD) });
  const yes = await web("/security/block", { ip: BAD, proof: proof(PASSWORD) }); assert.equal(yes.state, "blocked", yes.error); assert.equal(hand(state, BAD)[0].enabled, false); assert.equal((await web("/security/block", { ip: BAD, proof: proof(PASSWORD) })).status, 422);
  assert.notEqual((await web("/security/unblock", { ip: BAD })).status, 200); assert.equal((await web("/security/unblock", { ip: BAD, proof: proof(PASSWORD) })).state, "unblocked"); assert.equal(hand(state, BAD).length, 0);
  assert.match(readFileSync(env.VODIA_AUDIT_LOG, "utf8"), /setup_address_block/);
});
test("in the AI app: the switch, the plan, the person's yes, and the check", async () => {
  const off = await call("plan_block_address", { addresses: [BAD], reason: "test" }); assert.ok(off.bad); assert.match(off.text, /System-wide changes.* switch is off/);
  const on = await web("/permissions", { name: "system", on: true, minutes: 60, proof: proof(PASSWORD) }); assert.equal(on.status, 200, JSON.stringify(on).slice(0, 300));
  const used = await call("plan_block_address", { addresses: [PHONE], reason: "test" }); assert.ok(used.bad); assert.match(used.text, /in use by extension 2004 on a\.com/);
  const made = await call("plan_block_address", { addresses: [BAD, WEB], reason: "keeps coming back" }); assert.equal(made.bad, false, made.text); assert.match(made.text, new RegExp(`block ${BAD.replaceAll(".", "\\.")}\\. ${WEB.replaceAll(".", "\\.")} is in use by web sign-in admin`)); assert.equal(hand(state, BAD).length, 0);
  const args = { change_id: made.data.changeId, confirmation: made.data.requiredConfirmation }; assert.match((await call("apply_maintenance_change", args)).text, /NOT DONE YET/); assert.equal(hand(state, BAD).length, 0);
  const item = (await web("/approvals")).waiting.at(-1); assert.match(JSON.stringify(item.view), /not used by any phone/); await web("/approvals/decide", { id: item.id, seal: item.seal, yes: true, proof: proof(PASSWORD) });
  let done; do { done = await call("apply_maintenance_change", args); } while (/STILL APPLYING/.test(done.text)); assert.equal(done.bad, false, done.text); assert.match(done.text, /Blocked: 198\.51\.100\.7\. It stays until/); assert.equal(hand(state, BAD)[0].enabled, false);
  assert.match((await call("plan_unblock_address", { address: BAD, reason: "test" })).text, /"Deletes" switch is off/);
});
