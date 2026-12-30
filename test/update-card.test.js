// The update card: a drawn MCP app on get_connector_info. Real server, real MCP client, a stand-in PBX.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const dir = mkdtempSync(join(tmpdir(), "vodia-card-"));
const cli = (env, ...args) => execFileSync(process.execPath, ["auth-cli.js", ...args], { env: { ...env, VODIA_BOOTSTRAP_PASSWORD: "a long password" }, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
const pbx = createServer((req, res) => { res.setHeader("content-type", "application/json"); res.end(JSON.stringify(req.url.endsWith("/domains") ? { 1: { name: "one.example.com" } } : {})); });
const running = [];

async function start(label, buildText) {
  const port = 39100 + (process.pid % 400) * 2 + running.length, base = `http://127.0.0.1:${port}`, sub = join(dir, label);
  const buildFile = join(dir, `${label}-build.txt`);
  if (buildText) writeFileSync(buildFile, buildText);
  const env = { PATH: process.env.PATH, PUBLIC_BASE_URL: base, PORT: String(port), DB_PATH: join(dir, `${label}.db`), SESSION_SECRET: "x".repeat(40), ADMIN_TOKEN: "admin-token", MCP_BEARER_TOKEN: "local-token",
    VODIA_ADMIN_PROFILE: "operator", VODIA_URL: `http://127.0.0.1:${pbx.address().port}`, VODIA_USER: "u", VODIA_PASS: "p", VODIA_BUILD_FILE: buildFile,
    VODIA_PROVIDER_CONNECTION_STORE: `${sub}-p.enc`, VODIA_PROVIDER_CONNECTION_KEY_FILE: `${sub}-p.key`, VODIA_LEARNING_STORE: `${sub}-l.json`, VODIA_MSP_AUTHZ_DB: `${sub}-m.db` };
  const server = spawn(process.execPath, ["http.js"], { env, stdio: "ignore" });
  running.push(server);
  for (let i = 0; ; i++) { try { if ((await fetch(`${base}/health`)).ok) break; } catch {} if (i > 100) throw new Error("server did not start"); await new Promise((done) => setTimeout(done, 100)); }
  const token = /"(?:token|pat|value)":\s*"([^"]+)"/.exec(cli(env, "create-pat", "--user-id", JSON.parse(cli(env, "create-admin", "--email", "owner@example.com", "--name", "Owner")).id, "--name", "t", "--scopes", "mcp:read,mcp:admin"))[1];
  const client = new Client({ name: label, version: "1.0.0" }, { capabilities: {} });
  await client.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp-admin`), { requestInit: { headers: { authorization: `Bearer ${token}` } } }));
  return client;
}
const card = async (client, args = {}) => (await client.callTool({ name: "get_connector_info", arguments: args })).structuredContent.data.card;

test.before(async () => { await new Promise((done) => pbx.listen(0, "127.0.0.1", done)); });
test.after(() => { for (const server of running) server.kill(); pbx.close(); rmSync(dir, { recursive: true, force: true }); });

test("built today: green card with version, branch and build time", async () => {
  const stamp = new Date(Date.now() - 3600000).toISOString().slice(0, 16) + "Z";
  const client = await start("fresh", `update-notice ${stamp}`);
  const one = await card(client);
  assert.equal(one.state, "green"); assert.equal(one.headline, "Server was updated today");
  assert.equal(one.note, ""); assert.equal(one.branch, "update-notice"); assert.match(one.version, /^\d+\.\d+\.\d+$/); assert.ok(Date.parse(one.builtAt));
});

test("matching connected build stays green; an older one turns amber", async () => {
  const stamp = new Date(Date.now() - 3600000).toISOString().slice(0, 16) + "Z";
  const client = await start("match", `update-notice ${stamp}`);
  const version = (await card(client)).version;
  assert.equal((await card(client, { connected_build: `${version}+update-notice` })).state, "green");
  assert.equal((await card(client, { connected_build: "update-notice" })).state, "green");
  const old = await card(client, { connected_build: "1.0.2+main" });
  assert.match(old.note, /off and on/); assert.equal(old.state, "amber"); assert.equal(old.headline, "Refresh your connector"); assert.equal(old.connectedBuild, "1.0.2+main");
});

test("built over a day ago, or with no build file: plain card", async () => {
  const stale = new Date(Date.now() - 3 * 86400000).toISOString().slice(0, 16) + "Z";
  assert.equal((await card(await start("stale", `main ${stale}`))).state, "plain");
  const none = await card(await start("none", ""));
  assert.equal(none.state, "plain"); assert.equal(none.headline, "Server is running"); assert.equal(none.builtAt, null);
});

test("the card is a real app: the tool points at it and the page is served", async () => {
  const client = await start("app", `update-notice ${new Date().toISOString().slice(0, 16)}Z`);
  const tool = (await client.listTools()).tools.find((t) => t.name === "get_connector_info");
  const uri = tool._meta?.ui?.resourceUri;
  assert.equal(uri, "ui://vodia/update-card/v2/mcp-app.html");
  const page = (await client.readResource({ uri })).contents[0];
  assert.equal(page.mimeType, "text/html;profile=mcp-app");
  assert.match(page.text, /\[hidden\]\{display:none/);
  for (const id of ["headline", "version", "branch", "built"]) assert.ok(page.text.includes(`id="${id}"`), `card page has ${id}`);
});

test("the operator checks draw a report card", async () => {
  const client = await start("reports", ""), tools = (await client.listTools()).tools;
  for (const name of ["get_outage_history", "get_watch_list", "get_pbx_log", "check_certificates", "get_alert_debug", "get_change_history"])
    assert.equal(tools.find((t) => t.name === name)?._meta?.ui?.resourceUri, "ui://vodia/change-receipt/v1/mcp-app.html", name);
  const seen = await client.callTool({ name: "get_outage_history", arguments: { days: 1 } });
  assert.equal(seen.structuredContent.meta.receipt.title, "Outage history"); assert.ok(seen.structuredContent.data.outages, "the data keeps its shape");
});
