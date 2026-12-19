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

const dir = mkdtempSync(join(tmpdir(), "vodia-fixed-")), port = 38100 + (process.pid % 900), base = `http://127.0.0.1:${port}`;
const tz = { list: [{ name: "", value: "" }, { name: "Central Time Zone - 12/16 11:08", value: "CDT" }, { name: "Pacific Time Zone - 12/16 09:08", value: "PDT" }] };
const pbx = createServer((req, res) => {
  res.setHeader("content-type", "application/json");
  const at = new URL(req.url, "http://pbx");
  if (/user_settings\/2001$/.test(at.pathname)) return res.end(JSON.stringify({ alias: ["2001"], euse: "" }));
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


const plan = (client, changes) => client.callTool({ name: "plan_update_account", arguments: { domain: "one.example.com", account: "2001", changes, reason: "fixed dropdown test" } });

test("get_field_choices lists the eight feature sets", async () => {
  const client = await connect("lists");
  const result = await client.callTool({ name: "get_field_choices", arguments: { domain: "one.example.com", field: "euse" } });
  const values = result.structuredContent.data.choices.map((row) => row.value);
  assert.deepEqual(values, ["app", "class", "hotel", "mailbox", "noreg", "resident", "agent", "hotdesk"]);
  await client.close();
});

test("a feature set that is not on the list is refused with the real choices", async () => {
  const client = await connect("refused");
  const result = await plan(client, { euse: "spa" });
  assert.equal(result.isError, true);
  assert.match(result.content[0].text, /Hotel room \(hotel\)|Sensitive settings/);
  await client.close();
});

test("choose_setting offers the feature set as a dropdown", async () => {
  const client = await connect("choose");
  const result = await client.callTool({ name: "choose_setting", arguments: { domain: "one.example.com", account: "2001", field: "euse", ask_person: true } });
  assert.match(result.content[0].text, /Hotel room/);
  await client.close();
});

test("the tenant settings dropdowns read from the PBX page are offered", async () => {
  const client = await connect("tenant-lists");
  const result = await client.callTool({ name: "get_field_choices", arguments: { domain: "one.example.com", target: "tenant", field: "anonymous" } });
  assert.equal(result.isError, undefined, JSON.stringify(result.content).slice(0, 300));
  assert.deepEqual(result.structuredContent.data.choices.map((c) => c.value), ["false", "reject", "mailbox", "true", "ask", "all"]);
  const policy = await client.callTool({ name: "get_field_choices", arguments: { domain: "one.example.com", target: "tenant", field: "anipolicy" } });
  assert.deepEqual(policy.structuredContent.data.choices.map((c) => c.value), ["own", "domain", "nanpa", "ani"]);
  await client.close();
});
