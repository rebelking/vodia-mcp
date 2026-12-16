// choose_setting in apps without cards (Codex, Grok, terminals): a numbered list to answer by
// number, then the normal plan. Real server, real MCP client, no card support.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";

const dir = mkdtempSync(join(tmpdir(), "vodia-prompt-")), port = 39100 + (process.pid % 900), base = `http://127.0.0.1:${port}`;
const tz = { list: [{ name: "", value: "" }, { name: "Central Time Zone - 12/16 11:08", value: "CDT" }, { name: "Pacific Time Zone - 12/16 09:08", value: "PDT" }] };
const pbx = createServer((req, res) => {
  res.setHeader("content-type", "application/json");
  const at = new URL(req.url, "http://pbx");
  if (/user_settings\/2001$/.test(at.pathname)) return res.end(JSON.stringify({ alias: ["2001"], tz: "CDT" }));
  if (/account\/2001\/list\/list_timezones$/.test(at.pathname)) return res.end(JSON.stringify(tz));
  res.end(JSON.stringify(req.url.endsWith("/domains") ? { 1: { name: "one.example.com" } } : {}));
});
let server, token;
const cli = (env, ...args) => execFileSync(process.execPath, ["auth-cli.js", ...args], { env: { ...env, VODIA_BOOTSTRAP_PASSWORD: "a long password" }, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
async function connect(name, answer) {
  const client = new Client({ name, version: "1.0.0" }, { capabilities: answer ? { elicitation: { form: {} } } : {} });
  if (answer) client.setRequestHandler(ElicitRequestSchema, async (request) => answer(request.params));
  await client.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp-admin`), { requestInit: { headers: { authorization: `Bearer ${token}` } } }));
  return client;
}
const ask = (client, extra = {}) => client.callTool({ name: "choose_setting", arguments: { domain: "one.example.com", account: "2001", field: "tz", ...extra } });

test.before(async () => {
  await new Promise((done) => pbx.listen(0, "127.0.0.1", done));
  const env = { PATH: process.env.PATH, PUBLIC_BASE_URL: base, PORT: String(port), DB_PATH: join(dir, "auth.db"), SESSION_SECRET: "x".repeat(40), ADMIN_TOKEN: "admin-token", MCP_BEARER_TOKEN: "local-token",
    VODIA_ADMIN_PROFILE: "operator", VODIA_URL: `http://127.0.0.1:${pbx.address().port}`, VODIA_USER: "u", VODIA_PASS: "p",
    VODIA_PROVIDER_CONNECTION_STORE: join(dir, "p.enc"), VODIA_PROVIDER_CONNECTION_KEY_FILE: join(dir, "p.key"), VODIA_LEARNING_STORE: join(dir, "l.json"), VODIA_MSP_AUTHZ_DB: join(dir, "m.db") };
  server = spawn(process.execPath, ["http.js"], { env, stdio: "ignore" });
  for (let i = 0; ; i++) { try { if ((await fetch(`${base}/health`)).ok) break; } catch {} if (i > 100) throw new Error("server did not start"); await new Promise((done) => setTimeout(done, 100)); }
  token = /"(?:token|pat|value)":\s*"([^"]+)"/.exec(cli(env, "create-pat", "--user-id", JSON.parse(cli(env, "create-admin", "--email", "owner@example.com", "--name", "Owner")).id, "--name", "t", "--scopes", "mcp:read,mcp:admin"))[1];
});
test.after(() => { server.kill(); pbx.close(); rmSync(dir, { recursive: true, force: true }); });

test("an app without prompts or cards gets a numbered list to answer by number", async () => {
  const client = await connect("grok-like");
  const result = await ask(client, { ask_person: true });
  const text = result.content[0].text;
  assert.match(text, /1\. Tenant default/); assert.match(text, /2\. Central Time Zone \(CDT\) ← current/); assert.match(text, /3\. Pacific Time Zone \(PDT\)/);
  assert.match(text, /reply with a number/);
  assert.deepEqual(result.structuredContent.data.numbered.map((row) => row.value), ["", "CDT", "PDT"]);
  await client.close();
});

test("the person's number maps to a value the planner accepts", async () => {
  const client = await connect("codex-like");
  const listed = (await ask(client, { ask_person: true })).structuredContent.data;
  const picked = listed.numbered[3 - 1].value;
  assert.equal(picked, "PDT");
  const plan = await client.callTool({ name: listed.apply.planTool, arguments: { ...listed.apply.planArgs, changes: { tz: picked } } });
  assert.equal(plan.isError, undefined, JSON.stringify(plan.content));
  assert.equal(plan.structuredContent.data.request.body.tz, "PDT");
  await client.close();
});
