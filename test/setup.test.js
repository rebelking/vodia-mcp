// Starts the real server with no PBX and walks through the first-time setup.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { totpAt } from "../second-factor-v1.js";
import { join } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "vodia-mcp-")), port = 33100 + (process.pid % 900), base = `http://127.0.0.1:${port}`;
const env = { PATH: process.env.PATH, PUBLIC_BASE_URL: base, PORT: String(port), DB_PATH: join(dir, "auth.db"), SESSION_SECRET: "x".repeat(40), ADMIN_TOKEN: "admin-token", MCP_BEARER_TOKEN: "local-token",
  VODIA_PROVIDER_CONNECTION_STORE: join(dir, "p.enc"), VODIA_PROVIDER_CONNECTION_KEY_FILE: join(dir, "p.key"), VODIA_LEARNING_STORE: join(dir, "l.json"), VODIA_MSP_AUTHZ_DB: join(dir, "m.db") };
const server = spawn(process.execPath, ["http.js"], { env, stdio: "ignore" });
test.after(() => { server.kill(); rmSync(dir, { recursive: true, force: true }); });
test.before(async () => {
  for (let i = 0; i < 100; i++) { try { if ((await fetch(`${base}/health`)).ok) return; } catch {} await new Promise((done) => setTimeout(done, 100)); }
  throw new Error("server did not start");
});
const post = (path, body, headers = {}) => fetch(base + path, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", origin: base, ...headers }, body: JSON.stringify(body) });
const link = (email) => execFileSync(process.execPath, ["auth-cli.js", "setup-link", "--email", email], { env, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim().split("#")[1];
const register = (uri) => post("/register", { redirect_uris: [uri], client_name: "test", token_endpoint_auth_method: "none" }).then((reply) => reply.status);

test("a setup link creates the first administrator, once", async () => {
  const old = link("owner@example.com"), token = link("owner@example.com");
  assert.equal((await post("/setup-api/join/check", { token: old })).status, 410);
  assert.equal((await (await post("/setup-api/join/check", { token })).json()).owner, true);
  assert.equal((await post("/setup-api/join/accept", { token, password: "short" })).status, 422);
  const asked = await post("/setup-api/join/accept", { token, password: "a long password" });
  assert.equal(asked.status, 428);
  const step = await asked.json();
  assert.equal(step.reason, "code"); assert.equal(step.enroll, true); assert.match(step.setup.qr, /^<svg/);
  const secret = new URL(step.setup.uri).searchParams.get("secret");
  assert.equal((await post("/setup-api/login/code", { ticket: step.ticket, code: "12345" })).status, 403);
  const done = await post("/setup-api/login/code", { ticket: step.ticket, code: totpAt(secret, Math.floor(Date.now() / 30000)) });
  assert.equal(done.status, 200);
  const body = await done.json();
  assert.equal(body.admin, true); assert.equal(body.recoveryCodes.length, 10);
  // A password alone no longer signs in; the code or a recovery code does, and a recovery code works once.
  const second = await (await post("/setup-api/login", { email: "owner@example.com", password: "a long password" })).json();
  assert.equal(second.reason, "code"); assert.equal(second.enroll, false); assert.equal(second.setup, undefined);
  assert.equal((await post("/setup-api/login/code", { ticket: second.ticket, code: body.recoveryCodes[0] })).status, 200);
  const third = await (await post("/setup-api/login", { email: "owner@example.com", password: "a long password" })).json();
  assert.equal((await post("/setup-api/login/code", { ticket: third.ticket, code: body.recoveryCodes[0] })).status, 403);
  assert.equal((await post("/setup-api/join/accept", { token, password: "a long password" })).status, 410);
  const again = await (await post("/setup-api/join/check", { token: link("owner@example.com") })).json();
  assert.equal(again.kind, "password");
});
test("without a PBX, tools say how to connect one", async () => {
  const reply = await post("/mcp", { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_domains", arguments: {} } }, { authorization: "Bearer local-token" });
  assert.match(await reply.text(), /No PBX is connected yet/);
});
test("the shared token is refused from the internet", async () => {
  const ask = (headers) => post("/mcp", { jsonrpc: "2.0", id: 1, method: "tools/list" }, { authorization: "Bearer local-token", ...headers }).then((reply) => reply.status);
  assert.equal(await ask({}), 200); assert.equal(await ask({ "x-forwarded-for": "203.0.113.5" }), 401);
});
test("only known AI apps can register", async () => {
  for (const uri of ["https://claude.ai/api/mcp/auth_callback", "https://chatgpt.com/connector/oauth/abc_1", "https://grok.com/connectors-oauth-exchange-code/", "http://127.0.0.1:5555/callback/abc"]) assert.equal(await register(uri), 201, uri);
  for (const uri of ["https://evil.example/callback", "https://chatgpt.com.evil.example/connector/oauth/a", "https://chatgpt.com/share/x", "http://evil.example/callback"]) assert.equal(await register(uri), 400, uri);
});
test("updates and feature requests need a signed-in person", async () => {
  assert.equal((await fetch(`${base}/setup-api/updates`, { headers: { accept: "application/json" } })).status, 401);
  assert.equal((await post("/setup-api/updates", { ref: "main" })).status, 401);
  assert.equal((await post("/setup-api/feedback", { kind: "bug", title: "x", details: "y" })).status, 401);
});
test("the phone app QR code needs a signed-in person", async () => {
  assert.equal((await fetch(`${base}/setup-api/app-qr`, { headers: { accept: "application/json" } })).status, 401);
});
test("a phone can ask for a sign-in code; only a signed-in person can approve it", async () => {
  const started = await (await post("/setup-api/pair/start", {})).json();
  assert.match(started.code, /^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
  assert.equal((await (await post("/setup-api/pair/poll", { poll: started.poll })).json()).waiting, true);
  assert.equal((await post("/setup-api/pair/poll", { poll: "made-up" })).status, 410);
  assert.equal((await post("/setup-api/pair/approve", { code: started.code })).status, 401);
});
