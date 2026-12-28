import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { proof, signInWithCode } from "./second-factor-helper.js";
import { findParameter, mergeLines, paramRow } from "../template-params-v1.js";

test("only the named lines change; comments, order and other lines stay", () => {
  const made = mergeLines("# desk phones\r\nfeatures.a = 1\nfeatures.b=2\n", [{ key: "features.b", value: "3" }, { key: "features.new", value: "0" }]);
  assert.equal(made.value, "# desk phones\nfeatures.a = 1\nfeatures.b = 3\nfeatures.new = 0");
  assert.deepEqual(made.rows, [{ key: "features.b", before: "2", after: "3" }, { key: "features.new", before: null, after: "0" }]);
  assert.equal(mergeLines("a = 1\nb = 2\na = 3", [{ key: "a", value: null }]).value, "b = 2");
  assert.equal(mergeLines("", [{ key: "x", value: "1" }]).value, "x = 1");
  assert.throws(() => mergeLines("a = 1", [{ key: "b", value: null }]), /not in this parameter/);
  assert.throws(() => mergeLines("<settings/>", [{ key: "a", value: "1" }]), /XML/);
  assert.throws(() => mergeLines("", [{ key: "a", value: "1\nb = 2" }]), /one line/);
  assert.throws(() => mergeLines("", [{ key: "a b", value: "1" }]), /not a valid setting name/);
});
test("a parameter is found by name or label, and a new phone setting is pointed to the General parameter", () => {
  const rows = [{ name: "yealink-general", display: "Yealink General" }, { name: "snom-general", display: "snom General" }].map(paramRow);
  assert.equal(findParameter(rows, "Yealink general").name, "yealink-general");
  assert.throws(() => findParameter(rows, "features.io.account"), /add it as a line/);
});

const dir = mkdtempSync(join(tmpdir(), "vodia-params-")), port = 39100 + (process.pid % 700), base = `http://127.0.0.1:${port}`, PASSWORD = "a long password", T = "one.example.com";
const catalog = [["yealink-general", "Yealink General", "Yealink", true], ["fw-yealink-t58w", "Firmware T58W", "Yealink", false], ["fanvil-xml-general", "Fanvil General XML Parameters", "Fanvil", true]];
const store = { tenant: { "yealink-general": "features.a = 1" }, 2004: {} }, posts = [];
let ignore = false;
const list = (own, above) => catalog.map(([name, display, vendor, textarea]) => ({ name, display, vendor, textarea, override: Object.hasOwn(own, name), value: own[name] ?? "", default: above[name] ?? "" }));
const pbx = createServer((req, res) => {
  const parts = []; req.on("data", (p) => parts.push(p)); req.on("end", () => {
    const path = decodeURIComponent(new URL(req.url, "http://pbx").pathname), send = (value, status = 200) => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(value)); };
    const at = path === `/rest/domain/${T}/parameters` ? "tenant" : path === `/rest/user/2004@${T}/parameters` ? "2004" : null;
    if (!at) return path.endsWith("/parameters") ? send({}, 404) : send({});
    if (req.method === "POST") { const sent = JSON.parse(Buffer.concat(parts)); posts.push({ at, ...sent }); if (!ignore) { if (sent.value === "") delete store[at][sent.name]; else store[at][sent.name] = sent.value; } return send(true); }
    send(list(store[at], at === "tenant" ? {} : store.tenant));
  });
});
let env, server, admin, cookie, csrf;
const cli = (...args) => execFileSync(process.execPath, ["auth-cli.js", ...args], { env: { ...env, VODIA_BOOTSTRAP_PASSWORD: PASSWORD }, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
const web = async (path, data) => { const reply = await fetch(base + "/setup-api" + path, { method: data ? "POST" : "GET", headers: { "content-type": "application/json", origin: base, cookie: cookie || "", "x-setup-csrf": csrf || "" }, ...(data ? { body: JSON.stringify(data) } : {}) }); return { cookie: reply.headers.get("set-cookie"), ...(await reply.json()) }; };
async function call(name, args) {
  const reply = await fetch(base + "/mcp-admin", { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${admin}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }) });
  const raw = await reply.text(), result = JSON.parse(raw.startsWith("{") ? raw : raw.split("\n").find((l) => l.startsWith("data: ")).slice(6)).result;
  return { bad: Boolean(result.isError), text: result.content.map((i) => i.text).join("\n"), data: result.structuredContent?.data };
}
async function run(made) {
  assert.equal(made.bad, false, made.text); const args = { change_id: made.data.changeId, confirmation: made.data.confirmationRequired };
  assert.match((await call("apply_vodia_change", args)).text, /NOT DONE YET/);
  const item = (await web("/approvals")).waiting.at(-1); await web("/approvals/decide", { id: item.id, seal: item.seal, yes: true, proof: proof(PASSWORD) });
  let done; do { done = await call("apply_vodia_change", args); } while (/STILL APPLYING/.test(done.text)); return { ...done, item };
}
const plan = (more) => call("plan_template_parameter", { domain: T, parameter: "yealink-general", reason: "test", ...more });
test.before(async () => {
  await new Promise((d) => pbx.listen(0, "127.0.0.1", d));
  env = { PATH: process.env.PATH, PUBLIC_BASE_URL: base, PORT: String(port), DB_PATH: join(dir, "auth.db"), SESSION_SECRET: "x".repeat(40), ADMIN_TOKEN: "admin-token", MCP_BEARER_TOKEN: "local-token", VODIA_ADMIN_PROFILE: "full", VODIA_AUDIT_LOG: join(dir, "audit.jsonl"), VODIA_URL: `http://127.0.0.1:${pbx.address().port}`, VODIA_USER: "u", VODIA_PASS: "p", VODIA_PROVIDER_CONNECTION_STORE: join(dir, "p.enc"), VODIA_PROVIDER_CONNECTION_KEY_FILE: join(dir, "p.key"), VODIA_LEARNING_STORE: join(dir, "l.json"), VODIA_MSP_AUTHZ_DB: join(dir, "m.db") };
  server = spawn(process.execPath, ["http.js"], { env, stdio: "ignore" });
  for (let i = 0; ; i++) { try { if ((await fetch(`${base}/health`)).ok) break; } catch {} if (i > 200) throw new Error("server did not start"); await new Promise((d) => setTimeout(d, 100)); }
  admin = /"(?:token|pat|value)":\s*"([^"]+)"/.exec(cli("create-pat", "--user-id", JSON.parse(cli("create-admin", "--email", "owner@example.com", "--name", "Owner")).id, "--name", "t", "--scopes", "mcp:read,mcp:admin"))[1];
  const signedIn = await signInWithCode(web, { email: "owner@example.com", password: PASSWORD }); cookie = signedIn.cookie.split(";")[0]; csrf = signedIn.csrf;
  await web("/changes", { on: true, proof: proof(PASSWORD) });
});
test.after(() => { server.kill(); pbx.close(); rmSync(dir, { recursive: true, force: true }); });

test("the card data lists what is set at a level, and one vendor at a time", async () => {
  const tenant = await call("show_template_parameters", { domain: T });
  assert.equal(tenant.data.level, "tenant"); assert.deepEqual(tenant.data.vendors, ["Fanvil", "Yealink"]); assert.deepEqual(tenant.data.set.map((r) => r.name), ["yealink-general"]); assert.equal(tenant.data.parameters.length, 0);
  const ext = await call("show_template_parameters", { domain: T, extension: "2004", vendor: "yealink" });
  assert.equal(ext.data.set.length, 0); assert.equal(ext.data.parameters.length, 2); assert.equal(ext.data.parameters[0].inherited, "features.a = 1");
  assert.ok((await call("show_template_parameters", { domain: T, vendor: "Nokia" })).bad);
});
test("new lines on one extension keep the tenant's lines, and the tenant is not touched", async () => {
  const done = await run(await plan({ extension: "2004", settings: [{ key: "features.io.account", value: "1" }, { key: "features.io.call_timeout", value: "0" }] }));
  assert.equal(done.bad, false, done.text);
  assert.deepEqual(posts.at(-1), { at: "2004", name: "yealink-general", value: "features.a = 1\nfeatures.io.account = 1\nfeatures.io.call_timeout = 0" });
  assert.equal(store.tenant["yealink-general"], "features.a = 1");
  const shown = JSON.stringify(done.item); assert.match(shown, /Extension 2004 only/); assert.match(shown, /features\.io\.call_timeout/); assert.match(shown, /Its lines are copied/);
  assert.match((await plan({ extension: "2004", settings: [{ key: "features.io.account", value: "1" }] })).text, /already has this/);
});
test("without an extension the change is for the whole tenant, and the approval says so", async () => {
  const done = await run(await plan({ settings: [{ key: "features.b", value: "2" }] }));
  assert.equal(done.bad, false, done.text); assert.equal(store.tenant["yealink-general"], "features.a = 1\nfeatures.b = 2"); assert.match(JSON.stringify(done.item), /Every Yealink phone on one\.example\.com/);
});
test("a value somebody changed in the meantime is not overwritten", async () => {
  const made = await plan({ settings: [{ key: "features.c", value: "3" }] }); store.tenant["yealink-general"] += "\nfeatures.late = 1"; const count = posts.length;
  const done = await run(made); assert.ok(done.bad); assert.match(done.text, /changed after the plan/); assert.equal(posts.length, count);
});
test("a save the PBX ignored is reported, and wrong input is refused before anything is sent", async () => {
  ignore = true; const done = await run(await plan({ settings: [{ key: "features.d", value: "4" }] })); ignore = false; assert.match(done.text, /did not take: value/);
  const count = posts.length;
  for (const [args, words] of [[{}, /either settings/], [{ parameter: "features.io.account", value: "1" }, /add it as a line/], [{ parameter: "fw-yealink-t58w", settings: [{ key: "a", value: "1" }] }, /one value/], [{ settings: [{ key: "a", value: "1" }, { key: "a", value: "2" }] }, /twice/], [{ extension: "9999", settings: [{ key: "a", value: "1" }] }, /404/]]) { const no = await plan(args); assert.ok(no.bad); assert.match(no.text, words); }
  assert.equal(posts.length, count);
});
