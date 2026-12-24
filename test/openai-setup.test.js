// Setting up OpenAI for a tenant: from nothing to ready, with a pretend PBX and a pretend OpenAI.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { makeCerts } from "./certs-helper.js";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pretendAcme } from "./acme-helper.js";
import { proof, signInWithCode } from "./second-factor-helper.js";
import { openAiSetup, findWebhook, isPublicName, CALL_EVENT } from "../openai-setup-v1.js";

const dir = mkdtempSync(join(tmpdir(), "vodia-openai-")), port = 39700 + (process.pid % 800), base = `http://127.0.0.1:${port}`;
const PASSWORD = "a long password", D = "one.example.com", PROJECT = "proj_abcDEF1234567890";
const SHARED = "sk-proj-" + "Shared1234567890abcdef".repeat(2), OWN = "sk-proj-" + "Tenant0987654321fedcba".repeat(2), SECRET = "whsec_never_show_this_1234567890";
let trunks = [{ id: "3", name: "Carrier", disabled: "false", registrar: "sip.example.net" }];
const trunkFull = {};
// A new customer: no dial plan yet, and no default.
const settings = { default_dialplan: "", openai_prefix: "grok" };
let plans = [];
const agents = [], pbxCerts = [];
const agentSettings = { dial_plan: "" };
const dialplan = { name: "Default", global: false, glob: "", dnc: true, starcodes: "", internal: true, dps: [{ id: "29", preference: "10", trunk: "3", pattern: "*", replacement: "", cmc: "", sf: "", dis: "false" }] };
const body = (parts) => { try { return JSON.parse(Buffer.concat(parts).toString() || "{}"); } catch { return {}; } };
const pbx = createServer((req, res) => {
  const parts = []; req.on("data", (p) => parts.push(p)); req.on("end", () => {
    const path = decodeURIComponent(new URL(req.url, "http://pbx").pathname), post = req.method === "POST";
    res.setHeader("content-type", "application/json");
    if (path === `/rest/domain/${D}/domain_trunks`) { if (post) { const t = body(parts); trunks.push({ id: "5", name: t.name, disabled: "false", proxy: t.outbound_proxy, registrar: t.reg_registrar }); trunkFull["5"] = { ...t, id: "5" }; return res.end("5"); } return res.end(JSON.stringify(trunks)); }
    if (path === `/rest/domain/${D}/edit_trunk/5`) { if (post) Object.assign(trunkFull["5"], body(parts)); return res.end(JSON.stringify(trunkFull["5"] || {})); }
    if (path === `/rest/domain/${D}/dialplans`) { if (post) { plans.push({ name: body(parts).name, value: "1", inuse: false }); return res.end("1"); } return res.end(JSON.stringify(plans)); }
    if (path === `/rest/domain/${D}/settings`) { if (post) Object.assign(settings, body(parts)); return res.end(JSON.stringify(settings)); }
    if (path === `/rest/domain/${D}/edit_dialplan`) { if (post) Object.assign(dialplan, body(parts)); return res.end(JSON.stringify(new URL(req.url, "http://pbx").searchParams.get("dialplan") === "2" ? { ...dialplan, name: "Sales", dps: [] } : dialplan)); }
    if (path === "/rest/system/certs" && post) { if (pbxCerts.refuse) { res.statusCode = 403; return res.end(Buffer.concat(parts)); } pbxCerts.push(body(parts)); ai.reach = GOOD; return res.end("true"); }
    if (path === `/rest/domain/${D}/user_settings/800`) return res.end(JSON.stringify(agentSettings));
    if (path === `/rest/domain/${D}/users`) return res.end(JSON.stringify([{ usertype: "extensions", name: "100", alias: ["100"], displayname: "Front Desk" }, ...agents]));
    if (path === `/rest/ivrnode/801@${D}/settings`) return res.end(JSON.stringify({ match: "!1!100!" }));
    res.end(JSON.stringify(req.url.endsWith("/domains") ? { 1: { name: D } } : {}));
  });
});
// The pretend OpenAI: each key is a project of its own.
const NO_DNS = { reached: false, status: "fail", problems: [`${D} has no DNS record`] }, GOOD = { reached: true, status: "ok", problems: [], warnings: [] };
const ai = { reach: NO_DNS, hooks: [], refuseHooks: false, sample: 200, posts: 0, seenKeys: new Set() };
const openai = createServer((req, res) => {
  const parts = []; req.on("data", (p) => parts.push(p)); req.on("end", () => {
    const key = String(req.headers.authorization || "").replace("Bearer ", ""), at = new URL(req.url, "http://ai"), path = at.pathname.replace("/v1", "");
    if (path === "/reach") return res.end(JSON.stringify(ai.reach));
    ai.seenKeys.add(key);
    const send = (status, data) => { res.writeHead(status, { "content-type": "application/json", ...(status !== 401 ? { "openai-project": PROJECT } : {}) }); res.end(JSON.stringify(data)); };
    if (![SHARED, OWN].includes(key)) return send(401, { error: { message: `Incorrect API key provided: ${key}` } });
    if (path.startsWith("/models/")) return send(200, { id: path.slice(8) });
    if (ai.refuseHooks && path.startsWith("/webhook_endpoints")) return send(403, { error: { message: "Missing scopes: api.webhooks.write" } });
    if (path === "/webhook_endpoints" && req.method === "GET") return send(200, { object: "list", data: ai.hooks, has_more: false });
    if (path === "/webhook_endpoints") { ai.posts += 1; const hook = { id: `wh_${ai.hooks.length + 1}`, object: "webhook_endpoint", ...body(parts) }; ai.hooks.push(hook); return send(200, { ...hook, signing_secret: SECRET }); }
    const one = /^\/webhook_endpoints\/([^/]+)(\/test)?$/.exec(path), hook = ai.hooks.find((row) => row.id === one?.[1]);
    if (!hook) return send(404, { error: { message: "not found" } });
    if (one[2]) return send(200, { object: "webhook_endpoint.test", event_type: body(parts).event_type, status_code: ai.sample, success: true, webhook_endpoint_id: hook.id });
    ai.posts += 1; Object.assign(hook, body(parts)); return send(200, hook);
  });
});
// The pretend Cloudflare: one zone, and the records made in it.
const cloud = { records: [] };
const cloudflare = createServer((req, res) => {
  const parts = []; req.on("data", (p) => parts.push(p)); req.on("end", () => {
    const at = new URL(req.url, "http://cf"), path = at.pathname.replace("/client/v4", ""), send = (result) => { res.setHeader("content-type", "application/json"); res.end(JSON.stringify({ success: true, errors: [], result })); };
    if (path === "/user/tokens/verify") return send({ status: "active" });
    if (path === "/zones") return send([{ id: "z1", name: "example.com", status: "active", account: { name: "Test" } }]);
    if (path === "/zones/z1/dns_records" && req.method === "POST") { const made = { id: `r${cloud.records.length + 1}`, ...body(parts) }; cloud.records.push(made); return send(made); }
    if (req.method === "DELETE") { cloud.records = cloud.records.filter((row) => !path.endsWith(`/${row.id}`)); return send({}); }
    if (path.startsWith("/zones/z1/dns_records/")) return send(cloud.records.find((row) => path.endsWith(`/${row.id}`)) || null);
    if (path === "/zones/z1/dns_records") return send(cloud.records.filter((row) => !at.searchParams.get("name") || row.name === at.searchParams.get("name")));
    send(null);
  });
});
const acme = pretendAcme((name) => cloud.records.filter((row) => row.type === "TXT" && row.name === name).map((row) => row.content.replaceAll('"', "")));
let env, server, admin, cookie, csrf;
const cli = (...args) => execFileSync(process.execPath, ["auth-cli.js", ...args], { env: { ...env, VODIA_BOOTSTRAP_PASSWORD: PASSWORD }, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
const web = async (path, data) => { const reply = await fetch(base + "/setup-api" + path, { method: data ? "POST" : "GET", headers: { "content-type": "application/json", origin: base, cookie: cookie || "", "x-setup-csrf": csrf || "" }, ...(data ? { body: JSON.stringify(data) } : {}) }); const out = await reply.json(); Object.defineProperty(out, "cookie", { value: reply.headers.get("set-cookie") || "" }); return out; };
async function rpc(method, params) {
  const reply = await fetch(base + "/mcp-admin", { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${admin}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  const raw = await reply.text(); return JSON.parse(raw.startsWith("{") ? raw : raw.split("\n").find((l) => l.startsWith("data: ")).slice(6)).result;
}
const files = makeCerts(), everything = [];
const call = async (name, args) => { const result = await rpc("tools/call", { name, arguments: args }); everything.push(JSON.stringify(result)); return { bad: Boolean(result.isError), text: result.content.map((i) => i.text).join("\n"), data: result.structuredContent?.data }; };
const check = async () => { const out = await call("check_openai_setup", { domain: D }); assert.equal(out.bad, false, out.text); return { ...out, setup: out.data.openaiSetup, step: Object.fromEntries(out.data.openaiSetup.steps.map((row) => [row.id, row])) }; };
async function doFix(row, extra = {}) {
  const made = await call(row.fix.tool, { ...row.fix.arguments, ...extra }); assert.equal(made.bad, false, made.text);
  const args = { change_id: made.data.changeId, confirmation: made.data.confirmationRequired || made.data.requiredConfirmation }, tool = made.data.applyWith || "apply_vodia_change";
  assert.match((await call(tool, args)).text, /NOT DONE YET/);
  const item = (await web("/approvals")).waiting.at(-1); await web("/approvals/decide", { id: item.id, seal: item.seal, yes: true, proof: proof(PASSWORD) });
  let done; do { done = await call(tool, args); } while (/STILL APPLYING/.test(done.text));
  return { item, done };
}

test.before(async () => {
  await new Promise((d) => pbx.listen(0, "127.0.0.1", d)); await new Promise((d) => openai.listen(0, "127.0.0.1", d)); await new Promise((d) => cloudflare.listen(0, "127.0.0.1", d)); await acme.listen();
  process.env.VODIA_MCP_OPENAI_API = `http://127.0.0.1:${openai.address().port}/v1`;
  env = { PATH: process.env.PATH, PUBLIC_BASE_URL: base, PORT: String(port), DB_PATH: join(dir, "auth.db"), SESSION_SECRET: "x".repeat(40), ADMIN_TOKEN: "admin-token", MCP_BEARER_TOKEN: "local-token", VODIA_ADMIN_PROFILE: "full", VODIA_MCP_ACME_DIRECTORY: acme.url(), VODIA_MCP_ACME_POLL_MS: "1", PBX_BASE_URL: "https://203.0.113.5", VODIA_MCP_CLOUDFLARE_API: `http://127.0.0.1:${cloudflare.address().port}/client/v4`, VODIA_MCP_DNS_PROPAGATION_TIMEOUT_MS: "1", VODIA_MCP_DNS_PROPAGATION_RESOLVERS: "127.0.0.1", VODIA_MCP_OPENAI_API: process.env.VODIA_MCP_OPENAI_API,
    VODIA_URL: `http://127.0.0.1:${pbx.address().port}`, VODIA_USER: "u", VODIA_PASS: "p", VODIA_PROVIDER_CONNECTION_STORE: join(dir, "p.enc"), VODIA_PROVIDER_CONNECTION_KEY_FILE: join(dir, "p.key"), VODIA_LEARNING_STORE: join(dir, "l.json"), VODIA_MSP_AUTHZ_DB: join(dir, "m.db") };
  writeFileSync(join(dir, "ca.pem"), files["ca.pem"]); env.NODE_EXTRA_CA_CERTS = join(dir, "ca.pem");
  server = spawn(process.execPath, ["http.js"], { env, stdio: "ignore" });
  for (let i = 0; ; i++) { try { if ((await fetch(`${base}/health`)).ok) break; } catch {} if (i > 100) throw new Error("server did not start"); await new Promise((d) => setTimeout(d, 100)); }
  admin = /"(?:token|pat|value)":\s*"([^"]+)"/.exec(cli("create-pat", "--user-id", JSON.parse(cli("create-admin", "--email", "owner@example.com", "--name", "Owner")).id, "--name", "t", "--scopes", "mcp:read,mcp:admin"))[1];
  const signedIn = await signInWithCode(web, { email: "owner@example.com", password: PASSWORD }); cookie = signedIn.cookie.split(";")[0]; csrf = signedIn.csrf;
  await web("/changes", { on: true, proof: proof(PASSWORD) }); await web("/permissions", { name: "sensitive", on: true, proof: proof(PASSWORD) });
});
test.after(() => { server.kill(); cloudflare.close(); acme.close(); pbx.close(); openai.close(); rmSync(dir, { recursive: true, force: true }); });

test("a new customer goes from nothing to ready, one approved step at a time", async () => {
  let now = await check();
  assert.equal(now.setup.status, "todo");
  assert.deepEqual(now.setup.steps.map((row) => [row.id, row.status]), [["key", "todo"], ["name", "todo"], ["webhook", "waiting"], ["address", "todo"], ["trunk", "todo"], ["dialplan", "waiting"]]);
  assert.match(now.step.key.link, /\/setup$/); assert.equal(now.step.webhook.byHand.address, `https://${D}/openai`);
  assert.equal(ai.seenKeys.size, 0, "nothing is asked of OpenAI without a key");
  const early = await call("plan_openai_webhook", { domain: D }); assert.ok(early.bad); assert.match(early.text, /No OpenAI key/);

  assert.equal((await web("/ai-keys", { provider: "openai", key: SHARED })).keys.openai.saved, true);
  now = await check();
  assert.equal(now.step.key.status, "ok");
  // The name first: a webhook to an address that doesn't exist was once made, and the first caller found out.
  assert.match(now.step.name.text, /no DNS record/); assert.equal(now.step.webhook.status, "waiting"); assert.equal(now.step.webhook.fix, undefined);
  const nowhere = await call("plan_openai_webhook", { domain: D }); assert.ok(nowhere.bad); assert.match(nowhere.text, /no DNS record/); assert.equal(ai.posts, 0);
  // Without Cloudflare the person gets a way to connect it; with it, the MCP makes the record after an approval.
  assert.equal(now.step.name.fix, undefined); assert.equal(now.step.name.linkLabel, "Connect Cloudflare");
  // Saved the way the connections page saves it, without a zone ID and while the server runs.
  Object.assign(process.env, { VODIA_PROVIDER_CONNECTION_STORE: env.VODIA_PROVIDER_CONNECTION_STORE, VODIA_PROVIDER_CONNECTION_KEY_FILE: env.VODIA_PROVIDER_CONNECTION_KEY_FILE });
  (await import("../provider-connections-store-v1.js")).saveProviderConnection("cloudflare", { domain: "example.com", zoneId: "", apiToken: "cf-secret-token" });
  const linked = await call("cloudflare_check_connection", {}); assert.equal(linked.data.connected, true, linked.text); assert.equal(linked.data.zoneId, "z1");
  now = await check(); assert.equal(now.step.name.fix.tool, "cloudflare_plan_create_dns_record");
  const record = await doFix(now.step.name); assert.ok(JSON.stringify(record.item).includes("203.0.113.5"), "the approval page shows where it points");
  assert.deepEqual(cloud.records.map((row) => [row.type, row.name, row.content, row.proxied]), [["A", D, "203.0.113.5", false]]);
  const twice = await call("cloudflare_plan_create_dns_record", { name: D }); assert.ok(twice.bad); assert.match(twice.text, /already has 1 record/);
  assert.ok((await call("cloudflare_plan_create_dns_record", { name: "pbx.other.com" })).bad, "only names in the connected domain");
  ai.reach = { reached: true, status: "fail", problems: ["not trusted: DEPTH_ZERO_SELF_SIGNED_CERT"], warnings: [] };
  now = await check(); assert.equal(now.step.name.status, "todo"); assert.match(now.step.name.text, /certificate is not good/);
  // The certificate: needs the System-wide switch, proves the name in Cloudflare, and lands on the PBX.
  assert.equal(now.step.name.fix.tool, "plan_tenant_certificate");
  const off = await call("plan_tenant_certificate", { domain: D }); assert.ok(off.bad); assert.match(off.text, /"System-wide changes" switch is off/);
  await web("/permissions", { name: "system", on: true, proof: proof(PASSWORD) });
  pbxCerts.refuse = true; const refused = await doFix(now.step.name); pbxCerts.refuse = false;
  assert.ok(refused.done.bad); assert.match(refused.done.text, /PBX did not take the certificate \(HTTP 403\)/);
  const cert = await doFix(now.step.name); assert.equal(cert.done.bad, false, cert.done.text); assert.match(cert.done.text, /opens with a valid certificate/);
  assert.ok(JSON.stringify(cert.item).includes(`_acme-challenge.${D}`), "the approval page shows the temporary record");
  assert.equal(pbxCerts.length, 1); assert.equal(pbxCerts[0].type, "domain"); assert.match(pbxCerts[0].public, /BEGIN CERTIFICATE/); assert.match(pbxCerts[0].private, /BEGIN PRIVATE KEY/);
  assert.equal(cloud.records.filter((row) => row.type === "TXT").length, 0, "the temporary record is gone");
  assert.ok(!everything.join("").includes("PRIVATE KEY"), "the key never reaches the AI app, also not in an error");
  const already = await call("plan_tenant_certificate", { domain: D }); assert.ok(already.bad); assert.match(already.text, /already has a valid certificate/);
  await web("/permissions", { name: "system", on: false, proof: proof(PASSWORD) });
  ai.reach = { reached: false, status: "fail", problems: ["no answer on port 443 within 6 s"] }; assert.equal((await check()).step.name.status, "unknown", "this server may be the one that is blocked");
  ai.reach = GOOD; now = await check(); assert.equal(now.step.name.status, "ok"); assert.equal(now.step.webhook.status, "todo");
  assert.equal(now.step.trunk.project, PROJECT, "the project ID comes from the key, so nobody has to look it up");

  const hook = await doFix(now.step.webhook);
  assert.ok(JSON.stringify(hook.item).includes(`https://${D}/openai`), "the approval page shows the address");
  assert.match(hook.done.text, /webhook created/); assert.match(hook.done.text, /HTTP 200/);
  assert.deepEqual(ai.hooks.map((row) => [row.url, row.event_types]), [[`https://${D}/openai`, [CALL_EVENT]]]);

  await doFix((await check()).step.address); assert.equal(settings.openai_prefix, "grok openai", "the other prefix stays");
  await doFix((await check()).step.trunk); assert.equal(trunkFull["5"].reg_user, PROJECT);
  now = await check(); assert.match(now.step.dialplan.text, /no dial plan/);
  const made = await call("plan_create_dial_plan", { domain: D, name: "Default", reason: "test" }); assert.match(made.text, /default dial plan is None/);
  await doFix(now.step.dialplan); assert.equal(plans.length, 1);
  now = await check(); assert.match(now.step.dialplan.text, /No rule/); await doFix(now.step.dialplan);
  // The rules are right, but nothing uses the plan yet: that was once called ready.
  now = await check(); assert.equal(now.setup.status, "todo"); assert.match(now.step.dialplan.text, /not in use/); assert.match(now.step.dialplan.text, /every account without its own dial plan/);
  await doFix(now.step.dialplan); assert.equal(settings.default_dialplan, "1");
  now = await check(); assert.equal(now.setup.status, "ready", now.text); assert.match(now.text, /real test call/);
});

test("an agent with its own dial plan needs no default; with several plans the right one is offered, or the person is asked", async () => {
  const route = async (agent) => (await call("check_voice_agent_route", { domain: D, ...(agent ? { agent } : {}) })).data.openaiRoute;
  settings.default_dialplan = ""; assert.deepEqual((await route("800")).problems.map((row) => row.code), ["not-assigned"]);
  agentSettings.dial_plan = "1"; assert.equal((await route("800")).status, "ok"); assert.equal((await route()).status, "problem", "a new agent would have none");
  agentSettings.dial_plan = "";
  plans.push({ name: "Sales", value: "2" }); let now = await route();
  assert.equal(now.problems[0].fix.arguments.changes.default_dialplan, "1", "the one that already sends openai to the trunk");
  plans.push({ name: "Copy", value: "3" }); const shown = await check();
  assert.equal(shown.step.dialplan.status, "todo"); assert.match(shown.step.dialplan.text, /"Default", "Sales", "Copy"/); assert.equal(shown.step.dialplan.fix, undefined, "never guessed");
  plans.length = 1; settings.default_dialplan = "1"; now = await route(); assert.equal(now.status, "ok");
});

test("an agent without a script, and the switch it needs, are steps too", async () => {
  agents.push({ usertype: "ivrnodes", name: "800", alias: ["800"], displayname: "Hotel" }, { usertype: "ivrnodes", name: "801", alias: ["801"], displayname: "Keypad" });
  let now = await check(); assert.equal(now.setup.status, "todo"); assert.match(now.step.agents.text, /800 "Hotel" has no script/); assert.doesNotMatch(now.step.agents.text, /801/, "a keypad menu needs no script");
  assert.equal(now.step.switch, undefined, "the switch is on"); assert.equal(now.data.canWrite, true);
  await web("/permissions", { name: "sensitive", on: false, proof: proof(PASSWORD) });
  now = await check(); assert.equal(now.setup.steps[0].id, "switch"); assert.match(now.step.switch.link, /\/setup$/); assert.equal(now.data.canWrite, false);
  agents.length = 0; now = await check(); assert.equal(now.setup.status, "ready", "off is fine when nothing needs it");
  const shown = await call("show_voice_agent_builder", { domain: D }); assert.equal(shown.data.canWrite, false); assert.equal(shown.data.openaiSetup.steps[0].id, "switch", "a new agent will need it");
  await web("/permissions", { name: "sensitive", on: true, proof: proof(PASSWORD) });
});

test("planning the webhook again doesn't make a second one, and one without the call event is completed", async () => {
  const again = { fix: { tool: "plan_openai_webhook", arguments: { domain: D } } }, before = ai.posts;
  assert.match((await doFix(again)).done.text, /already there/); assert.equal(ai.posts, before);
  ai.hooks[0].event_types = ["batch.completed"];
  const now = await check(); assert.equal(now.step.webhook.fixLabel, "Add the call event");
  ai.sample = 404;
  const done = (await doFix(now.step.webhook)).done;
  assert.match(done.text, /call event added/); assert.match(done.text, /answered HTTP 404/, "the PBX's real answer is told, not hidden");
  assert.deepEqual(ai.hooks[0].event_types, ["batch.completed", CALL_EVENT]); assert.equal(ai.hooks.length, 1); ai.sample = 200;
});

test("a key that may not make webhooks gets the exact values to paste", async () => {
  ai.refuseHooks = true;
  const now = await check(); assert.equal(now.step.webhook.status, "unknown"); assert.deepEqual(now.step.webhook.byHand.event, CALL_EVENT);
  const plan = await call("plan_openai_webhook", { domain: D });
  assert.ok(plan.bad, "refused before a person is asked to approve it"); assert.match(plan.text, /by hand/); assert.ok(plan.text.includes(`https://${D}/openai`)); ai.refuseHooks = false;
});

test("a tenant's own key is used before the shared one, and other tenants don't get it", async () => {
  const bad = await web("/ai-keys", { provider: "openai", tenant: "https://x/y", key: OWN }); assert.match(JSON.stringify(bad), /tenant/);
  const saved = await web("/ai-keys", { provider: "openai", tenant: D.toUpperCase(), key: OWN });
  assert.deepEqual(saved.tenants.map((row) => [row.tenant, row.endsWith]), [[D, OWN.slice(-4)]]); assert.equal(saved.keys.openai.endsWith, SHARED.slice(-4));
  ai.seenKeys.clear(); const now = await check();
  assert.deepEqual([...ai.seenKeys], [OWN]); assert.match(now.step.key.text, /saved for this tenant/);
  const plan = await call("plan_openai_webhook", { domain: D });
  await web("/ai-keys/remove", { provider: "openai", tenant: D });
  const args = { change_id: plan.data.changeId, confirmation: plan.data.requiredConfirmation }; await call("apply_maintenance_change", args);
  const item = (await web("/approvals")).waiting.at(-1); await web("/approvals/decide", { id: item.id, seal: item.seal, yes: true, proof: proof(PASSWORD) });
  const done = await call("apply_maintenance_change", args); assert.match(done.text, /key changed after the plan/, "an approval for one project is never used in another");
  ai.seenKeys.clear(); await check(); assert.deepEqual([...ai.seenKeys], [SHARED]);
});

test("a refused key, another project, an empty address setting and an unknown tenant are told apart", async () => {
  const route = { status: "ok", trunk: { id: "5", name: "OpenAI" }, dialPlan: { id: "1", name: "Default" }, problems: [] }, args = { domain: D, model: "gpt-realtime-2.1", route, trunk: { reg_user: PROJECT }, prefix: "openai" };
  const of = async (more) => Object.fromEntries((await openAiSetup({ ...args, key: SHARED, ...more })).steps.map((row) => [row.id, row]));
  const refused = "sk-" + "x".repeat(40), dead = await of({ key: refused }); assert.equal(dead.key.status, "todo"); assert.ok(!JSON.stringify(dead).includes(refused));
  const other = await of({ trunk: { reg_user: "proj_someoneElse12345" } }); assert.equal(other.trunk.status, "todo"); assert.equal(other.trunk.fix.arguments.changes.reg_user, PROJECT);
  assert.equal((await of({ prefix: "" })).address.status, "unknown", "empty is not called broken: agents answer on tenants like that");
  assert.equal((await of({ prefix: null })).address.status, "unknown");
  assert.equal((await of({ domain: "pbx.local" })).webhook.fix, undefined);
  assert.equal(isPublicName("localhost"), false);
  assert.equal(findWebhook([{ url: `https://${D}/openai/`, event_types: [CALL_EVENT] }], `https://${D}/openai`).ready, true);
  assert.equal((await openAiSetup({ ...args, key: SHARED, prefix: "" })).status, "unsure");
  assert.ok((await call("plan_openai_webhook", { domain: "other.example.com" })).bad);
});

test("the builder card shows the same steps, and no key or signing secret ever reaches the AI app", async () => {
  const shown = await call("show_voice_agent_builder", { domain: D }); assert.equal(shown.data.openaiSetup.steps.length, 6);
  const all = everything.join("\n"); for (const secret of [SHARED, OWN, SECRET, "cf-secret-token"]) assert.ok(!all.includes(secret));
});

test("a certificate made with certbot goes from the setup page to the PBX, checked first", async () => {
  const good = { domain: D, certificate: files["leaf.pem"] + files["int.pem"], privateKey: files["leaf.key"] }, before = pbxCerts.length;
  assert.deepEqual((await web("/certificates")).tenants, [D]);
  const seen = await web("/certificates/check", good); assert.deepEqual(seen.problems, []); assert.equal(seen.status, "warn", "it ends within 30 days");
  assert.match((await web("/certificates/check", { ...good, certificate: files["leaf.pem"] })).problems.join(), /intermediate/, "cert.pem instead of fullchain.pem");
  for (const [bad, why] of [[{ privateKey: files["other.key"] }, /does not belong to this certificate/], [{ privateKey: files["leaf-enc.key"] }, /protected by a password/], [{ domain: "nobody.example.com" }, /not on this PBX/], [{ privateKey: "" }, /both files/], [{ domain: "" }, /Choose a tenant/]]) {
    const no = await web("/certificates", { ...good, ...bad, proof: proof(PASSWORD) }); assert.match(no.error, why);
  }
  const ec = join(dir, "ec"); execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", `${ec}.key`, "-out", `${ec}.pem`, "-days", "60", "-subj", `/CN=${D}`, "-addext", `subjectAltName=DNS:${D}`], { stdio: "ignore" });
  const { readFileSync } = await import("node:fs");
  assert.match((await web("/certificates/check", { domain: D, certificate: readFileSync(`${ec}.pem`, "utf8"), privateKey: readFileSync(`${ec}.key`, "utf8") })).problems.join(), /--key-type rsa/);
  assert.equal((await web("/certificates", good)).reason, "confirm", "a person proves it is them"); assert.equal(pbxCerts.length, before, "nothing was sent so far");
  ai.reach = NO_DNS; assert.match((await web("/certificates/check", good)).warnings.join(), /no DNS record/); ai.reach = GOOD;
  pbxCerts.refuse = true; const refused = await web("/certificates", { ...good, proof: proof(PASSWORD) }); pbxCerts.refuse = false;
  assert.match(refused.error, /did not take the certificate \(HTTP 403\)/); assert.ok(!JSON.stringify(refused).includes("PRIVATE KEY"));
  const done = await web("/certificates", { ...good, proof: proof(PASSWORD) }); assert.equal(done.ok, true, JSON.stringify(done)); assert.equal(done.live.good, true);
  assert.deepEqual(pbxCerts.at(-1), { type: "domain", public: good.certificate, private: good.privateKey }); assert.ok(!JSON.stringify(done).includes("PRIVATE KEY"));
});
