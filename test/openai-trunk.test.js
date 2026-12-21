// The OpenAI trunk template: a gateway trunk to sip.api.openai.com over TLS, for AI voice agents.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { proof, signInWithCode } from "./second-factor-helper.js";

const dir = mkdtempSync(join(tmpdir(), "vodia-oai-")), port = 39100 + (process.pid % 700), base = `http://127.0.0.1:${port}`;
const PASSWORD = "a long password";
const trunks = [], posted = [];
const pbx = createServer((req, res) => {
  const parts = []; req.on("data", (part) => parts.push(part)); req.on("end", () => {
    const path = decodeURIComponent(new URL(req.url, "http://pbx").pathname);
    res.setHeader("content-type", "application/json");
    if (path === "/rest/domain/one.example.com/domain_trunks") {
      if (req.method === "POST") { const body = JSON.parse(Buffer.concat(parts).toString()); posted.push(body); trunks.push({ id: String(trunks.length + 1), ...body }); return res.end("{}"); }
      return res.end(JSON.stringify(trunks));
    }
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
  assert.equal((await web("/permissions", { name: "sensitive", on: true, proof: proof(PASSWORD) })).ok, true);
});
test.after(() => { server.kill(); pbx.close(); rmSync(dir, { recursive: true, force: true }); });



test("OpenAI is a predefined trunk and asks for the project ID", async () => {
  const listed = await call("list_predefined_trunks", {});
  assert.match(listed.text + JSON.stringify(listed.data), /OpenAI/);
  const asked = await call("plan_create_predefined_trunk", { domain: "one.example.com", provider: "openai" });
  assert.equal(asked.bad, false, asked.text);
  assert.equal(asked.data.needsInput, true); assert.equal(asked.data.missing[0].field, "project_id");
  const wrong = await call("plan_create_predefined_trunk", { domain: "one.example.com", provider: "openai", project_id: "not-a-project" });
  assert.ok(wrong.bad); assert.match(wrong.text, /proj_/);
});

test("the OpenAI trunk is planned, approved and created with OpenAI's SIP settings", async () => {
  const made = await call("plan_create_predefined_trunk", { domain: "one.example.com", provider: "OpenAI", project_id: "proj_abcDEF1234567890" });
  assert.equal(made.bad, false, made.text);
  const change = { change_id: made.data.changeId, confirmation: made.data.confirmationRequired };
  await call("apply_vodia_change", change);
  const item = (await (await web("/approvals")).waiting).at(-1);
  await web("/approvals/decide", { id: item.id, seal: item.seal, yes: true, proof: proof(PASSWORD) });
  const done = await call("apply_vodia_change", change);
  assert.equal(done.bad, false, done.text);
  const body = posted.at(-1);
  assert.equal(body.type, "gateway"); assert.equal(body.name, "OpenAI");
  assert.equal(body.outbound_proxy, "sip:sip.api.openai.com;transport=tls");
  assert.equal(body.reg_user, "proj_abcDEF1234567890");
  assert.equal(body.hru, "sip:proj_abcDEF1234567890@sip.api.openai.com;transport=tls");
  assert.equal(body.hf, "{ext}"); assert.equal(body.from_source, "pai");
  const again = await call("plan_create_predefined_trunk", { domain: "one.example.com", provider: "openai", project_id: "proj_abcDEF1234567890" });
  assert.ok(again.bad); assert.match(again.text, /already exists/);
});
