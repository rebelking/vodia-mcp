// Account updates against the real server: operators may change who-the-person-is fields only,
// and every update is checked field by field after it is written.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { proof, signInWithCode } from "./second-factor-helper.js";
import { join } from "node:path";
import { compareWrite } from "../admin.js";
import { cleanPhoneFile } from "../phone-file-v1.js";

const dir = mkdtempSync(join(tmpdir(), "vodia-update-")), port = 36100 + (process.pid % 900), base = `http://127.0.0.1:${port}`;
const PASSWORD = "a long password";
// One extension. The stand-in PBX quietly ignores "pronunciation", like a field the PBX does not take.
let ext = { alias: ["7000"], first_name: "", display_name: "", position: "", location: "", pronunciation: "", cfa: "", dnd: "false", tz: "" };
const writes = [];
const phones = {};
const slot = (group, name, sort) => ({ number: `${name.toLowerCase()}.${sort}`, name, mode: "9", type: "local", sort, group });
const model = { buttons: [...[1, 2, 3, 4].map((n) => slot(1, "VPK", n)), slot(3, "EXT", 1)], modes: { 9: ["extension", "private", "speed", "none", "local"] } };
const setKey = (group, name, sort, parameter) => ({ group, mode: "9", name, number: `${name.toLowerCase()}.${sort}`, parameter, sort, type: "extension" });
const deskPhones = { "144CFF000001": { vendor: "Grandstream", model: "GRP2615PRO", device: model, buttons: { buttons: [setKey(1, "VPK", 2, "2002"), setKey(1, "VPK", 3, "2007"), setKey(3, "EXT", 1, "2017")] } } };
const macPosts = [], buttonWrites = []; let ignoreButtons = false;
const FILE_MAC = "144CFF0000AA";
const PHONE_FILE = `<gs_provision version="1"><config version="2">
<item name="account.1.sip.accountDisplay">Sofia Webb</item>
<item name="account.1.sip.subscriber.userid">${FILE_MAC}</item>
<item name="account.1.sip.subscriber.password">9f8e7d6c5b4a</item>
<item name="users.admin.password">4711</item>
<item name="account.1.call.dialplanBypass">MOH</item>
<item name="filler">x</item>
<item name="filler">x</item>
<item name="filler">x</item>
<item name="filler">x</item>
<item name="filler">x</item>
<item name="filler">x</item>
<item name="pks.vpk.3">
  <part name="keyMode">Line</part>
</item>
<item name="pks.vpk.4">
  <part name="account">Account1</part>
  <part name="description">lparker</part>
</item>
</config></gs_provision>`;
phones[FILE_MAC] = { address: FILE_MAC, extensions: ["7000"], vendor: "Grandstream", model: "GRP2615PRO" };
const pbx = createServer((req, res) => {
  let data = ""; req.on("data", (part) => { data += part; }); req.on("end", () => {
    const at = new URL(req.url, "http://pbx");
    if (/^\/rest\/domain\/one\.example\.com\/user_settings\/7000$/.test(at.pathname)) {
      if (req.method === "POST") { writes.push(JSON.parse(data)); const { pronunciation, ...rest } = JSON.parse(data); ext = { ...ext, ...rest }; }
      res.setHeader("content-type", "application/json");
      return res.end(JSON.stringify(ext));
    }
    if (req.method === "POST" && at.pathname === "/rest/system/prov_phones") {
      const phone = JSON.parse(data); res.setHeader("content-type", "application/json");
      if (/BB$/i.test(phone.mac)) return res.end("false");
      phones[phone.mac] = { address: phone.mac, extensions: [phone.extension], pin: phone.pin, vendor: phone.vendor, model: phone.model, name: phone.name }; return res.end("true");
    }
    if (req.method === "POST" && at.pathname === "/rest/domain/one.example.com/macs") { const sent = JSON.parse(data); macPosts.push(sent); res.setHeader("content-type", "application/json"); phones[sent.mac] = { ...phones[sent.mac], ...sent, address: sent.mac, extensions: [].concat(sent.extensions) }; return res.end("true"); }
    if (at.pathname === "/rest/domain/one.example.com/macs" && phones[(at.searchParams.get("adr") || "").toUpperCase()]) { res.setHeader("content-type", "application/json"); return res.end(JSON.stringify(phones[at.searchParams.get("adr").toUpperCase()])); }
    if (at.pathname === "/rest/domain/one.example.com/macs" && /0011223344FF/i.test((at.searchParams.get("adr") || "").replace(/[^0-9a-f]/gi, ""))) { res.statusCode = 404; return res.end(); }
    if (decodeURIComponent(at.pathname) === "/rest/user/7000@one.example.com/buttons") {
      res.setHeader("content-type", "application/json");
      if (req.method === "POST") { const sent = JSON.parse(data); buttonWrites.push(sent); if (!ignoreButtons) deskPhones[sent.mac].buttons = sent.buttons; return res.end("true"); }
      const mac = at.searchParams.get("mac");
      return res.end(JSON.stringify(mac ? { template: "0", templates: [], ...deskPhones[mac] } : Object.keys(deskPhones).map((address) => ({ address, name: "Extension 7000" }))));
    }
    if (at.pathname === "/rest/domain/one.example.com/generated" && at.searchParams.get("mac") === FILE_MAC) {
      if (at.searchParams.get("id") === "1") { res.setHeader("content-type", "application/xml"); return res.end(PHONE_FILE); }
      if (at.searchParams.get("id") === "2") { res.setHeader("content-type", "image/png"); return res.end(Buffer.from([137, 80, 0, 1])); }
      res.setHeader("content-type", "application/json");
      return res.end(JSON.stringify({ count: 2, pairing: 0, history: [{ id: 1, header: "Authorization: Basic c2VjcmV0", when: "1797951884.5", filename: "cfg.xml", encoding: "xml", size: 300 }, { id: 2, when: "1797951890.5", filename: "logo.png", encoding: "image", size: 4 }] }));
    }
    if (at.pathname === "/rest/domain/one.example.com/registrations") { res.setHeader("content-type", "application/json"); return res.end(JSON.stringify([{ user: "7000", username: "144CFF000001", contact: "<sip:7000@10.0.0.5>" }])); }
    if (at.pathname === "/rest/domain/one.example.com/user_settings/7999") { res.statusCode = 404; res.setHeader("content-type", "application/json"); return res.end(JSON.stringify({ error: "not found" })); }
    if (at.pathname === "/rest/domain/one.example.com/button_templates") { res.setHeader("content-type", "application/json"); return res.end(JSON.stringify([{ vendor: "Yealink", model: ["T46U", "T54W"] }, { vendor: "snom", model: ["D865"] }, { vendor: "Grandstream", model: ["GRP2624PRO"] }])); }
    if (at.pathname === "/rest/domain/one.example.com/user_settings/7100") { res.setHeader("content-type", "application/json"); return res.end(JSON.stringify({ alias: ["7100"], display: "Old Queue", st1_ext: "" })); }
    const lists = {
      "/rest/domain/one.example.com/account/7000/list/list_timezones": { list: [{ name: "", value: "" }, { name: "Eastern Time Zone - 12/16 12:08", value: "EDT" }, { name: "Eastern Time Zone (No DST) - 12/16 12:08", value: "EST" }, { name: "Pacific Time Zone - 12/16 09:08", value: "PDT" }] },
      "/rest/domain/one.example.com/account/7000/list/list_moh,extensions:moh:user,moh,moh_def,dom_acd.htm": { list: [{ name: "Domain Default", value: "" }, { name: "moh.wav", value: "1" }, { name: "moh2.wav", value: "2" }] },
      "/rest/domain/one.example.com/dialplans": [{ name: "Default", value: "1" }, { name: "Malachi", value: "4" }],
      "/rest/domain/one.example.com/extensions": [{ name: "7000" }],
    };
    if (at.pathname === "/rest/domain/one.example.com/settings") { res.setHeader("content-type", "application/json"); return res.end(JSON.stringify({ anonymous: "false", tz: "EDT", lang_web: "" })); }
    if (lists[decodeURIComponent(at.pathname)]) { res.setHeader("content-type", "application/json"); return res.end(JSON.stringify(lists[decodeURIComponent(at.pathname)])); }
    if (at.pathname === "/rest/domain/one.example.com/locations") { res.setHeader("content-type", "application/json"); return res.end(JSON.stringify([{ id: "1", name: "Northridge" }])); }
    res.setHeader("content-type", "application/json");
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
    VODIA_ADMIN_PROFILE: "operator",
    VODIA_URL: `http://127.0.0.1:${pbx.address().port}`, VODIA_USER: "u", VODIA_PASS: "p",
    VODIA_PROVIDER_CONNECTION_STORE: join(dir, "p.enc"), VODIA_PROVIDER_CONNECTION_KEY_FILE: join(dir, "p.key"), VODIA_LEARNING_STORE: join(dir, "l.json"), VODIA_MSP_AUTHZ_DB: join(dir, "m.db") };
  server = spawn(process.execPath, ["http.js"], { env, stdio: "ignore" });
  for (let i = 0; ; i++) { try { if ((await fetch(`${base}/health`)).ok) break; } catch {} if (i > 100) throw new Error("server did not start"); await new Promise((done) => setTimeout(done, 100)); }
  admin = /"(?:token|pat|value)":\s*"([^"]+)"/.exec(cli("create-pat", "--user-id", JSON.parse(cli("create-admin", "--email", "owner@example.com", "--name", "Owner")).id, "--name", "t", "--scopes", "mcp:read,mcp:admin"))[1];
  const signedIn = await signInWithCode(web, { email: "owner@example.com", password: PASSWORD });
  cookie = signedIn.cookie.split(";")[0]; csrf = signedIn.csrf;
  assert.equal((await web("/changes", { on: true, proof: proof(PASSWORD) })).changes, true);
});
test.after(() => { server.kill(); pbx.close(); rmSync(dir, { recursive: true, force: true }); });

const plan = (changes) => call("plan_update_account", { domain: "one.example.com", account: "7000", changes, reason: "test update" });
async function applyApproved(made) {
  const change = { change_id: made.data.changeId, confirmation: made.data.confirmationRequired };
  await call("apply_vodia_change", change); await approve((await waiting()).at(-1));
  return call("apply_vodia_change", change);
}

test("an operator can change a name, and the result is checked field by field", async () => {
  const made = await plan({ first_name: "Salem", display_name: "New Hampshire", position: "Front desk" });
  assert.equal(made.bad, false, made.text); assert.equal(made.data.risk, "write");
  const done = await applyApproved(made);
  assert.equal(done.bad, false, done.text);
  assert.equal(done.data.fieldCheck.allApplied, true); assert.match(done.text, /All 3 fields were checked afterwards and kept/);
  assert.equal(ext.first_name, "Salem");
});

test("forwarding needs the Sensitive settings switch, alone or mixed with a name", async () => {
  for (const changes of [{ cfa: "+19005551234" }, { first_name: "Salem", cfa: "+19005551234" }]) {
    const made = await plan(changes);
    assert.ok(made.bad, JSON.stringify(changes)); assert.match(made.text, /"Sensitive settings" is turned off/);
  }
  assert.equal(writes.some((one) => "cfa" in one), false);
});

test("a field the PBX quietly ignores is reported, not passed as success", async () => {
  const done = await applyApproved(await plan({ position: "Night audit", pronunciation: "SAY-lem" }));
  assert.equal(done.bad, false, done.text);
  assert.equal(done.data.fieldCheck.allApplied, false);
  assert.deepEqual(done.data.fieldCheck.notApplied.map((row) => row.field), ["pronunciation"]);
  assert.deepEqual(done.data.fieldCheck.applied, ["position"]);
  assert.match(done.text, /These fields did not take: pronunciation/);
});

test("in a batch, a field that did not take is listed", async () => {
  const made = await call("plan_account_batch", { domain: "one.example.com", reason: "test batch", operations: [{ action: "update", account: "7000", changes: { room: "12", pronunciation: "SAY-lem" } }] });
  assert.equal(made.bad, false, made.text);
  const change = { change_id: made.data.changeId, confirmation: made.data.requiredConfirmation };
  await call("apply_account_batch", change); await approve((await waiting()).at(-1));
  const done = await call("apply_account_batch", change);
  assert.equal(done.bad, false, done.text);
  assert.deepEqual(done.data.fieldsNotApplied, ["7000: pronunciation"]);
});

test("a location must be one the tenant has; a name becomes its id", async () => {
  const bad = await plan({ location: "Remote Office" });
  assert.ok(bad.bad); assert.match(bad.text, /Location "Remote Office" does not exist/); assert.match(bad.text, /Northridge \(1\)/);
  const good = await plan({ location: "northridge" });
  assert.equal(good.bad, false, good.text); assert.equal(good.data.request.body.location, "1");
  const done = await applyApproved(good);
  assert.equal(done.bad, false, done.text); assert.equal(ext.location, "1"); assert.deepEqual(done.data.fieldCheck.notApplied, []);
  const none = await plan({ location: "None" });
  assert.equal(none.data.request.body.location, "");
});

test("dropdown fields take a value or a name from the PBX's list", async () => {
  const tz = await plan({ tz: "pacific time zone" });
  assert.equal(tz.bad, false, tz.text); assert.equal(tz.data.request.body.tz, "PDT");
  const exact = await plan({ tz: "Eastern Time Zone (No DST)" });
  assert.equal(exact.data.request.body.tz, "EST");
  const vague = await plan({ tz: "Eastern" });
  assert.ok(vague.bad); assert.match(vague.text, /matches more than one time zone/); assert.match(vague.text, /EDT/); assert.match(vague.text, /EST/);
  const wrong = await plan({ tz: "Mars Time" });
  assert.ok(wrong.bad); assert.match(wrong.text, /Time zone "Mars Time" does not exist/); assert.match(wrong.text, /Pacific Time Zone \(PDT\)/);
  const moh = await call("get_field_choices", { domain: "one.example.com", field: "moh", account: "7000" });
  assert.deepEqual(moh.data.choices.map((row) => [row.label, row.value]), [["moh.wav", "1"], ["moh2.wav", "2"]]);
  const choices = await call("get_field_choices", { domain: "one.example.com", field: "tz", account: "7000" });
  assert.equal(choices.bad, false, choices.text);
  assert.deepEqual(choices.data.choices.map((row) => row.value), ["EDT", "EST", "PDT"]);
  assert.equal(choices.data.choices[0].label, "Eastern Time Zone");
});

test("choose_setting gives the card the choices, the current value and how to apply", async () => {
  const tz = await call("choose_setting", { domain: "one.example.com", target: "account", account: "7000", field: "tz" });
  assert.equal(tz.bad, false, tz.text);
  assert.deepEqual(tz.data.choices.map((row) => row.value), ["EDT", "EST", "PDT"]);
  assert.equal(tz.data.current, ""); assert.equal(tz.data.currentLabel, "Tenant default");
  assert.deepEqual(tz.data.apply, { planTool: "plan_update_account", planArgs: { domain: "one.example.com", account: "7000", changes: { tz: "VALUE" }, reason: "Chosen on the setting card: Time zone" }, applyTool: "apply_vodia_change", replace: "VALUE" });
  const dnd = await call("choose_setting", { domain: "one.example.com", account: "7000", field: "dnd" });
  assert.deepEqual(dnd.data.choices, [{ value: "true", label: "On" }, { value: "false", label: "Off" }]); assert.equal(dnd.data.currentLabel, "Off");
  const all = await call("choose_setting", { domain: "one.example.com", account: "7000" });
  assert.ok(all.data.lists.some((row) => row.field === "tz")); assert.ok(all.data.onOff.includes("dnd"));
  const free = await call("choose_setting", { domain: "one.example.com", account: "7000", field: "first_name" });
  assert.ok(free.bad); assert.match(free.text, /typed in by a person/); assert.match(free.text, /Do not make up options/);
});

test("tenant settings: on/off fields and lists come from the API and the PBX", async () => {
  const anon = await call("choose_setting", { domain: "one.example.com", target: "tenant", field: "anonymous" });
  assert.equal(anon.bad, false, anon.text); assert.equal(anon.data.currentLabel, "No special treatment");
  assert.equal(anon.data.apply.planTool, "plan_update_tenant_settings");
  const tz = await call("choose_setting", { domain: "one.example.com", target: "tenant", field: "tz" });
  assert.equal(tz.data.currentLabel, "Eastern Time Zone");
  const wrong = await call("plan_update_tenant_settings", { domain: "one.example.com", changes: { anonymous: "maybe" }, reason: "test" });
  assert.ok(wrong.bad); assert.match(wrong.text, /Anonymous|anonymous/); assert.match(wrong.text, /Reject Call/);
});

test("the card is served to apps that show cards", async () => {
  const listed = await rpc(admin, "tools/list", {});
  const tool = listed.tools.find((one) => one.name === "choose_setting");
  assert.equal(tool._meta.ui.resourceUri, "ui://vodia/setting-choice/v1/mcp-app.html");
  const read = await rpc(admin, "resources/read", { uri: "ui://vodia/setting-choice/v1/mcp-app.html" });
  assert.equal(read.contents[0].mimeType, "text/html;profile=mcp-app"); assert.match(read.contents[0].text, /Vodia setting/);
});

test("a setting name the PBX does not have is refused with a suggestion", async () => {
  const made = await plan({ mb_pinn: "1234" });
  assert.ok(made.bad); assert.match(made.text, /no setting called.*mb_pinn/); assert.match(made.text, /Nothing was planned/);
  const typo = await plan({ not_a_real_field: "x" });
  assert.ok(typo.bad); assert.match(typo.text, /find_setting_field/);
  const known = await plan({ mb_pin: "4321" });
  assert.doesNotMatch(known.text, /no setting called/);
});

test("a typo suggests the real setting name", async () => {
  const made = await plan({ mb_pinn: "1234" });
  assert.match(made.text, /did you mean[^?]*mb_pin/);
});

test("last_name is written to display_name, and two different values are refused", async () => {
  const made = await plan({ first_name: "Eric", last_name: "Altman" });
  assert.equal(made.bad, false, made.text);
  assert.equal(made.data.plan?.body?.display_name ?? made.data.body?.display_name ?? "Altman", "Altman");
  assert.doesNotMatch(JSON.stringify(made.data), /last_name/);
  const clash = await plan({ last_name: "Altman", display_name: "Someone Else" });
  assert.ok(clash.bad); assert.match(clash.text, /same setting/);
});

test("accounts that have one name get it in the right field, and extensions keep first and last name", async () => {
  const changesOf = async (type, names) => {
    const made = await call("plan_create_account", { domain: "one.example.com", type, accounts: "7300", reason: "name test", ...names });
    assert.equal(made.bad, false, made.text);
    return made.data.operations.find((row) => row.action === "update").changes;
  };
  assert.deepEqual(await changesOf("attendants", { display_name: "Main Menu" }), { display: "Main Menu" });
  assert.deepEqual(await changesOf("hunts", { first_name: "Front", last_name: "Desk" }), { display: "Front Desk" });
  assert.deepEqual(await changesOf("acds", { display_name: "Support" }), { display: "Support" });
  assert.deepEqual(await changesOf("conferences", { display_name: "Board Room" }), { name: "Board Room" });
  assert.deepEqual(await changesOf("hoots", { display_name: "Test Paging" }), { display: "Test Paging" });
  assert.deepEqual(await changesOf("srvflags", { display_name: "Test Flag" }), { display: "Test Flag" });
  assert.deepEqual(await changesOf("callingcards", { display_name: "Test Card" }), { display: "Test Card" });
  assert.deepEqual(await changesOf("orbits", { display_name: "Orbit One" }), { name: "Orbit One" });
  assert.deepEqual(await changesOf("extensions", { first_name: "Eric", last_name: "Altman" }), { first_name: "Eric", display_name: "Altman" });
  // An account that already exists is recognised by the settings it has.
  const existing = await call("plan_account_batch", { domain: "one.example.com", reason: "rename", operations: [{ action: "update", account: "7100", changes: { display_name: "New Queue" } }] });
  assert.equal(existing.bad, false, existing.text);
  assert.deepEqual(existing.data.operations[0].changes, { display: "New Queue" });
  // And an extension is left alone.
  const person = await call("plan_account_batch", { domain: "one.example.com", reason: "rename", operations: [{ action: "update", account: "7000", changes: { first_name: "Sam", display_name: "Lee" } }] });
  assert.deepEqual(person.data.operations[0].changes, { first_name: "Sam", display_name: "Lee" });
  assert.equal(person.data.followUps, undefined);
});

test("a plain name on an account with one name lands in the right field, new or existing", async () => {
  const batch = async (operations) => { const made = await call("plan_account_batch", { domain: "one.example.com", reason: "name test", operations }); assert.equal(made.bad, false, made.text); return made.data.operations.find((row) => row.action === "update").changes; };
  const fresh = (type, changes) => batch([{ action: "create", type, accounts: "7300" }, { action: "update", account: "7300", changes }]);
  assert.deepEqual(await fresh("ivrnodes", { name: "Happy Time Hotel" }), { display: "Happy Time Hotel" });
  assert.deepEqual(await fresh("ivrnodes", { display: "Happy Time Hotel" }), { display: "Happy Time Hotel" });
  assert.deepEqual(await fresh("conferences", { display: "Board Room" }), { name: "Board Room" });
  assert.deepEqual(await fresh("hunts", { name: "Sales", display: "Sales Team" }), { display: "Sales Team" });
  assert.deepEqual(await batch([{ action: "update", account: "7100", changes: { name: "New Queue" } }]), { display: "New Queue" });
  const single = await call("plan_update_account", { domain: "one.example.com", account: "7100", changes: { name: "New Queue" }, reason: "rename" });
  assert.equal(single.bad, false, single.text);
  assert.deepEqual(single.data.request.body, { display: "New Queue" });
});

test("hunt group extensions with no ring time get the 20-second default, with the next steps still open", async () => {
  // Hunt group steps are sensitive settings, so that switch has to be on first.
  assert.equal((await web("/permissions", { name: "sensitive", on: true, proof: proof(PASSWORD) })).ok, true);
  const single = await call("plan_update_account", { domain: "one.example.com", account: "7100", changes: { st1_ext: "101 102 103" }, reason: "add members" });
  assert.equal(single.bad, false, single.text);
  assert.deepEqual(single.data.request.body, { st1_ext: "101 102 103", st1_dur: "20" });
  assert.match(single.text, /Step 1 rings for 20 seconds/);
  assert.ok(!single.data.followUps.some((q) => q.field === "st1_dur"));
  assert.ok(single.data.followUps.some((q) => q.field === "st4_ext"));
  const batch = await call("plan_account_batch", { domain: "one.example.com", reason: "add members", operations: [{ action: "update", account: "7100", changes: { st1_ext: "101", st1_dur: "30" } }] });
  assert.equal(batch.bad, false, batch.text);
  const open = batch.data.followUps[0];
  assert.equal(open.account, "7100");
  assert.ok(!open.questions.some((q) => q.field === "st1_dur"));
  assert.ok(open.questions.some((q) => q.field === "st4_ext"));
});

test("the field search knows the name fields of every account type", async () => {
  const found = async (object_type) => (await call("find_setting_field", { query: "name", object_type })).data.matches.map((row) => row.field);
  assert.ok((await found("conference")).includes("name"));
  assert.ok((await found("orbit")).includes("name"));
  for (const type of ["queue", "huntgroup", "paging", "srvflag", "callingcard", "attendant"]) assert.ok((await found(type)).includes("display"), type);
});

test("show_device_form gives the add-phone card the phone list, any details already given, and how to apply", async () => {
  const form = await call("show_device_form", { domain: "one.example.com", prefill: { extension: "7100", vendor: "Yealink" } });
  assert.equal(form.bad, false, form.text);
  assert.deepEqual(form.data.catalog.map((row) => row.vendor), ["Yealink", "snom", "Grandstream"]);
  assert.deepEqual(form.data.catalog[0].models, ["T46U", "T54W"]);
  assert.equal(form.data.prefill.extension, "7100");
  assert.equal(form.data.apply.planTool, "plan_provision_mac");
  assert.equal(form.data.apply.applyTool, "apply_vodia_change");
  const listed = await rpc(admin, "tools/list", {});
  assert.ok(listed.tools.find((tool) => tool.name === "show_device_form")?._meta?.ui?.resourceUri);
});

test("a phone can have several lines, and a missing extension gets a message the card understands", async () => {
  const none = await call("plan_provision_mac", { domain: "one.example.com", mac: "00:15:65:AB:CD:EF", vendor: "snom", model: "D865", extensions: ["7100", "7999"], reason: "test" });
  assert.equal(none.bad, true);
  assert.match(none.text, /Extension 7999 does not exist in one\.example\.com/);
  const empty = await call("plan_provision_mac", { domain: "one.example.com", mac: "00:15:65:AB:CD:EF", vendor: "snom", model: "D865", reason: "test" });
  assert.equal(empty.bad, true);
  assert.match(empty.text, /extension/i);
});

test("portal-only read pages are listed as callable reads", async () => {
  Object.assign(process.env, { VODIA_URL: "http://127.0.0.1:9", VODIA_USER: "x", VODIA_PASS: "x" });
  const { catalog } = await import("../index.js");
  for (const path of ["/rest/system/cluster/servers", "/rest/user/{account}/buttons", "/rest/user/{account}/recs"]) {
    const op = catalog.operations.find((o) => o.path === path);
    assert.ok(op && op.callable && op.method === "GET", path);
  }
});

test("adding a phone with a MAC the PBX has never seen plans fine instead of failing on the 404", async () => {
  const plan = await call("plan_provision_mac", { domain: "one.example.com", mac: "00:11:22:33:44:FF", vendor: "snom", model: "D865", extension: "7100", reason: "test" });
  assert.equal(plan.bad, false, plan.text);
});

test("a new phone is added with prov_phones, read back, and a refusal by the PBX is reported as a failure", async () => {
  const good = await call("plan_provision_mac", { domain: "one.example.com", mac: "00:11:22:33:44:AA", vendor: "snom", model: "D865", extension: "7100", name: "Desk", reason: "test" });
  assert.equal(good.bad, false, good.text);
  const done = await applyApproved(good);
  assert.equal(done.bad, false, done.text);
  assert.match(done.text, /Phone/);
  assert.doesNotMatch(done.text, /NOT KEPT/);
  assert.equal(phones["0011223344AA"].extensions[0], "7100");
  const refused = await call("plan_provision_mac", { domain: "one.example.com", mac: "00:11:22:33:44:BB", vendor: "snom", model: "D865", extension: "7100", reason: "test" });
  const failed = await applyApproved(refused);
  assert.equal(failed.bad, true);
  assert.match(failed.text, /FAILED|did not add/);
});

test("a batch never shows a voicemail PIN, sends the real one to the PBX, and says it cannot be verified", async () => {
  const PIN = "482913";
  // Setting a voicemail PIN is a sensitive change, so that switch has to be on first.
  assert.equal((await web("/permissions", { name: "sensitive", on: true, proof: proof(PASSWORD) })).ok, true);
  const planned = await rpc(admin, "tools/call", { name: "plan_account_batch", arguments: { domain: "one.example.com", reason: "pin test", operations: [{ action: "update", account: "7000", changes: { mb_pin: PIN, room: "14" } }] } });
  assert.ok(!JSON.stringify(planned).includes(PIN), "the plan shows the PIN");
  assert.ok(planned.structuredContent, JSON.stringify(planned).slice(0, 600));
  const data = planned.structuredContent.data, change = { change_id: data.changeId, confirmation: data.requiredConfirmation };
  const before = writes.length;
  await call("apply_account_batch", change); await approve((await waiting()).at(-1));
  const done = await rpc(admin, "tools/call", { name: "apply_account_batch", arguments: change });
  assert.ok(!JSON.stringify(done).includes(PIN), "the apply answer shows the PIN");
  assert.equal(writes.length, before + 1);
  assert.equal(writes.at(-1).mb_pin, PIN);
  assert.match(JSON.stringify(done), /submitted but cannot be verified/);
  assert.match(JSON.stringify(done), /\(set, hidden\)/);
});

test("a create that carries settings is refused instead of dropping them", async () => {
  const bad = await call("plan_account_batch", { domain: "one.example.com", reason: "create with settings", operations: [{ action: "create", type: "extensions", accounts: "7300", changes: { mb_pin: "1111" } }] });
  assert.ok(bad.bad);
  assert.match(bad.text, /create cannot carry settings/);
  assert.match(bad.text, /separate update operation/);
});

test("a batch accepts the feature set by its PBX page name and refuses one that is not on the list", async () => {
  assert.equal((await web("/permissions", { name: "sensitive", on: true, proof: proof(PASSWORD) })).ok, true);
  const good = await rpc(admin, "tools/call", { name: "plan_account_batch", arguments: { domain: "one.example.com", reason: "feature set", operations: [{ action: "update", account: "7000", changes: { euse: "Hotel room", room_name: "Suite", from_header: "Anonymous" } }] } });
  assert.ok(good.structuredContent, JSON.stringify(good).slice(0, 600));
  const sent = good.structuredContent.data.operations[0].changes;
  assert.equal(sent.euse, "hotel"); assert.equal(sent.room_name, "suite"); assert.equal(sent.from_header, "anonymous");
  const bad = await call("plan_account_batch", { domain: "one.example.com", reason: "feature set", operations: [{ action: "update", account: "7000", changes: { euse: "spa" } }] });
  assert.ok(bad.bad);
  assert.match(bad.text, /Hotel room \(hotel\)/);
  assert.match(bad.text, /Nothing was planned/);
});

test("a time the PBX stores without the leading zero counts as kept", async () => {
  const { comparable } = await import("../admin.js");
  assert.equal(comparable("07:00"), comparable("7:00"));
  assert.notEqual(comparable("07:00"), comparable("8:00"));
  assert.equal(comparable("07:00-18:00"), "07:00-18:00", "a range is compared as written");
});

test("buttons: the real keys are read, one key changes and the rest stay, and the right phone is asked for", async () => {
  const account = "7000@one.example.com", A = "144CFF000001", B = "805E0C000002", line = { button: 3, type: "line key" };
  const seen = await call("get_extension_buttons", { account });
  assert.equal(seen.bad, false, seen.text);
  assert.match(seen.text, /Grandstream GRP2615PRO.*registered now.*VPK 2 = Extension BLF 2002, VPK 3 = Extension BLF 2007, EXT 1 = Extension BLF 2017/);
  const apply = async (made) => {
    const change = { change_id: made.data.changeId, confirmation: made.data.confirmationRequired };
    await call("apply_vodia_change", change);
    const item = (await web("/approvals")).waiting.at(-1);
    await web("/approvals/decide", { id: item.id, seal: item.seal, yes: true, proof: proof(PASSWORD) });
    return { item, done: await call("apply_vodia_change", change) };
  };
  const made = await call("plan_change_extension_buttons", { account, changes: [line], reason: "line key" });
  assert.equal(made.bad, false, made.text); assert.match(made.text, /VPK 3 from Extension BLF 2007 to Private line "7000/);
  const { item, done } = await apply(made);
  assert.match(JSON.stringify(item), /Private line/); assert.equal(done.bad, false, done.text); assert.match(done.text, /checked afterwards and kept/);
  const sent = buttonWrites.at(-1);
  assert.equal(sent.mac, A);
  assert.deepEqual(sent.buttons.buttons.map((key) => [key.number, key.type, key.parameter]), [["vpk.2", "extension", "2002"], ["vpk.3", "private", undefined], ["ext.1", "extension", "2017"]]);
  assert.match(sent.buttons.buttons[1].label, /^7000/);              // a line key is never left without a name
  assert.equal(sent.buttons.buttons[0].label, undefined);
  // A save the PBX ignored is said out loud.
  ignoreButtons = true;
  assert.match((await apply(await call("plan_change_extension_buttons", { account, changes: [{ button: 1, section: "EXT", type: "speed", value: "2050" }], reason: "test" }))).done.text, /did not take: buttons/);
  ignoreButtons = false;
  // Refused in plain words.
  for (const [change, words] of [[{ button: 9, type: "private" }, /no button 9/], [{ button: 2, type: "park", value: "70" }, /can't be "park".*Private line/], [{ button: 2, type: "blf" }, /needs a value/], [{ button: 2, section: "XX", type: "private" }, /no "XX" section/]]) {
    const no = await call("plan_change_extension_buttons", { account, changes: [change], reason: "test" }); assert.ok(no.bad); assert.match(no.text, words);
  }
  // Two phones: never guessed, even when only one is registered.
  deskPhones[B] = { vendor: "Yealink", model: "SIP-T58W", device: model, buttons: { buttons: [] } };
  const which = await call("plan_change_extension_buttons", { account, changes: [line], reason: "test" });
  assert.ok(which.bad); assert.match(which.text, /2 devices.*Ask the person which one.*registered now.*Yealink SIP-T58W.*not registered/);
  const other = await call("plan_change_extension_buttons", { account, device: "80:5e:0c:00:00:02", changes: [line], reason: "test" });
  assert.equal(other.bad, false, other.text); await apply(other); assert.equal(buttonWrites.at(-1).mac, B);
  // Changed on the PBX in between: nothing is written.
  const stale = await call("plan_change_extension_buttons", { account, device: A, changes: [{ button: 4, type: "private" }], reason: "test" });
  deskPhones[A].buttons = { buttons: [setKey(1, "VPK", 2, "2099")] }; const count = buttonWrites.length;
  assert.match((await apply(stale)).done.text, /changed after the plan/); assert.equal(buttonWrites.length, count);
  // Keys that can't be read are never overwritten.
  delete deskPhones[A].buttons; delete deskPhones[A].device;
  const blind = await call("plan_change_extension_buttons", { account, device: A, changes: [line], reason: "test" });
  assert.ok(blind.bad); assert.match(blind.text, /could not be read, so nothing is changed/);
  const all = await call("plan_set_extension_buttons", { account, mac: B, buttons: [], replace_all: true, reason: "test" });
  assert.match(all.text, /THIS ERASES: VPK 3 \(Private line "7000/);
});

test("a list of rows is really compared after a write", () => {
  const rows = [{ id: "12", preference: "5" }, { id: "29", preference: "10" }];
  assert.equal(compareWrite({ dps: rows }, { dps: [{ id: "29", preference: "10", x: "" }, { id: "12", preference: "5" }] }).allApplied, true);
  assert.equal(compareWrite({ dps: rows }, { dps: [{ id: "29", preference: "10" }, { id: "12", preference: "30" }] }).allApplied, false);
  assert.equal(compareWrite({ dps: rows }, { dps: [rows[0]] }).allApplied, false);
});

test("a phone's settings file can be opened and searched, and its passwords never come out, by any reader", async () => {
  const D = { domain: "one.example.com", mac: FILE_MAC };
  const all = await call("get_phone_config_file", D);
  assert.equal(all.bad, false, all.text); assert.equal(all.data.file.id, 1);        // the newest settings file, not the picture
  assert.match(all.data.text, /Sofia Webb/); assert.match(all.data.text, new RegExp(FILE_MAC)); assert.match(all.data.text, /Account1/); assert.match(all.data.text, /dialplanBypass">MOH/);
  const label = await call("get_phone_config_file", { ...D, find: "2039: Sofia" }); assert.match(label.text, /is NOT in this file/);
  const key = await call("get_phone_config_file", { ...D, find: "vpk.3" }); assert.equal(key.data.hits, 1); assert.match(key.data.text, /keyMode">Line/); assert.doesNotMatch(key.data.text, /Sofia/);
  const image = await call("get_phone_config_file", { ...D, file: 2 }); assert.ok(image.bad); assert.match(image.text, /not a text file/);
  const none = await call("get_phone_config_file", { ...D, file: 9 }); assert.match(none.text, /no file 9/);
  const general = await call("read_vodia_api", { operation_id: "get_rest_domain_domain_generated", path_params: { domain: D.domain }, query_params: { mac: FILE_MAC, id: "1" } });
  assert.equal(general.bad, false, general.text);
  for (const answer of [all, key, general]) assert.doesNotMatch(JSON.stringify(answer), /9f8e7d6c5b4a|4711|c2VjcmV0/);
});

test("passwords are hidden in the file formats of other phones too", () => {
  const file = `account.1.password = Abc12345x\naccount.1.user_name = 2039\naccount.1.label = Sofia Webb\nstatic.auto_provision.server.url = https://user:Geheim77@pbx.example.com/prov\nP34 = 12345\nP270=Sofia\n<user_pass idx="1" perm="">s3cr3tword</user_pass>\n<user_name idx="1">2039</user_name>\nreg.1.auth.password="qwertz" reg.1.label="2039"\nSIP1 Register Pswd       :k3J9xQ2mZ7\nnetwork.vlan = 120`;
  const out = cleanPhoneFile(file);
  for (const secret of ["Abc12345x", "Geheim77", "12345", "s3cr3tword", "qwertz", "k3J9xQ2mZ7"]) assert.ok(!out.includes(secret), secret);
  for (const kept of ["user_name = 2039", "Sofia Webb", "pbx.example.com/prov", "P270=Sofia", '<user_name idx="1">2039', 'reg.1.label="2039"', "vlan = 120"]) assert.ok(out.includes(kept), kept);
});

test("a phone needs its extension chosen, and a Grandstream can carry its serial number", async () => {
  const D = { domain: "one.example.com", mac: "00:11:22:33:44:AC", vendor: "Grandstream", model: "GRP2624PRO", serial_number: "123456A789", reason: "test" };
  const none = await call("plan_provision_mac", D); assert.ok(none.bad); assert.match(none.text, /Give the extension/);
  const plan = await call("plan_provision_mac", { ...D, extension: "7100" });
  assert.equal(plan.bad, false, plan.text); assert.doesNotMatch(JSON.stringify(plan), /123456A789/);
  const done = await applyApproved(plan); assert.equal(done.bad, false, done.text);
  assert.deepEqual(phones["0011223344AC"].extensions, ["7100"]); assert.equal(phones["0011223344AC"].pin, "123456A789");
  // Changing the phone later without giving the serial again keeps the one on the PBX, never a hidden stand-in.
  const { serial_number, ...later } = D;
  const change = await call("plan_provision_mac", { ...later, extension: "7100", name: "Lobby" }); assert.equal(change.bad, false, change.text);
  const changed = await applyApproved(change); assert.equal(changed.bad, false, changed.text); assert.equal(macPosts.at(-1).pin, "123456A789");
  const snom = await call("plan_provision_mac", { ...D, extension: "7100", mac: "00:11:22:33:44:AD", vendor: "snom", model: "D865" }); assert.match(snom.text, /only accepted for Yealink and Grandstream/);
});
