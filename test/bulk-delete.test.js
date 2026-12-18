// Bulk account delete against the real server: a stand-in PBX counts every delete,
// and nothing is deleted without the destructive switch and a person's approval.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { proof, signInWithCode } from "./second-factor-helper.js";
import { join } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "vodia-bulkdel-")), port = 35100 + (process.pid % 900), base = `http://127.0.0.1:${port}`;
const PASSWORD = "a long password", deletes = [];
// Accounts on the stand-in PBX. 2046-2050 have a bulk-import name; 3000 is a phone that keeps re-registering.
const accounts = new Map([
  ...[2046, 2047, 2048, 2049, 2050].map((n) => [String(n), { alias: [String(n)], first_name: `Person ${n}\tp${n}@example.net\t+1202555${n}` }]),
  ["3000", { alias: ["3000"], first_name: "Desk", display_name: "Phone" }],
]);
let reg = 0;
const pbx = createServer((req, res) => {
  let data = ""; req.on("data", (part) => { data += part; }); req.on("end", () => {
    const at = new URL(req.url, "http://pbx");
    const del = /^\/rest\/domain\/one\.example\.com\/addacc\/([^/]+)$/.exec(at.pathname);
    if (req.method === "DELETE" && del) { const ext = decodeURIComponent(del[1]); deletes.push(ext); accounts.delete(ext); res.setHeader("content-type", "application/json"); return res.end("{}"); }
    const read = /^\/rest\/domain\/one\.example\.com\/user_settings\/([^/]+)$/.exec(at.pathname);
    if (req.method === "GET" && read) {
      const row = accounts.get(decodeURIComponent(read[1]));
      if (!row) { res.statusCode = 404; return res.end(""); }
      res.setHeader("content-type", "application/json");
      return res.end(JSON.stringify({ ...row, last_adr: `tcp:10.0.0.1:${reg++}` }));
    }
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
    VODIA_ADMIN_PROFILE: "full", VODIA_ENABLE_DESTRUCTIVE: "true",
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

test("a number that does not exist stops the plan", async () => {
  const made = await call("plan_delete_accounts", { domain: "one.example.com", accounts: "2046-2051", reason: "remove bad import" });
  assert.ok(made.bad); assert.match(made.text, /do not exist.*2051/); assert.equal(deletes.length, 0);
});

test("skip_missing leaves out numbers that are already gone", async () => {
  const made = await call("plan_delete_accounts", { domain: "one.example.com", accounts: "2046-2051", reason: "remove bad import", skip_missing: true });
  assert.equal(made.bad, false, made.text);
  assert.equal(made.data.count, 5); assert.deepEqual(made.data.skippedBecauseMissing, ["2051"]);
  assert.equal(deletes.length, 0);
});

test("a range is deleted once, only after a person approves the whole list", async () => {
  const made = await call("plan_delete_accounts", { domain: "one.example.com", accounts: "2046-2050", reason: "remove bad import" });
  assert.equal(made.bad, false, made.text);
  assert.equal(made.data.count, 5); assert.equal(made.data.requiredConfirmation, "DELETE 5 ACCOUNTS ON one.example.com");
  assert.ok(!made.data.accounts[0].label.includes("\t"));
  const change = { change_id: made.data.changeId, confirmation: made.data.requiredConfirmation };
  assert.match((await call("apply_delete_accounts", change)).text, /NOT DONE YET/); assert.equal(deletes.length, 0);
  const [item] = await waiting();
  assert.equal(item.view.careful, true); assert.equal(item.view.rows.length, 5);
  assert.deepEqual(item.view.rows.map((row) => row.name), ["2046", "2047", "2048", "2049", "2050"]);
  assert.equal((await approve(item)).ok, true);
  const done = await call("apply_delete_accounts", change);
  assert.equal(done.bad, false, done.text);
  assert.equal(done.data.deleted, 5); assert.ok(done.data.results.every((row) => row.verifiedGone === true));
  assert.deepEqual(deletes, ["2046", "2047", "2048", "2049", "2050"]);
  assert.ok((await call("apply_delete_accounts", change)).bad); assert.equal(deletes.length, 5);
});

test("a phone re-registering does not block its delete", async () => {
  const made = await call("plan_delete_accounts", { domain: "one.example.com", accounts: "3000", reason: "old desk phone" });
  const change = { change_id: made.data.changeId, confirmation: made.data.requiredConfirmation };
  await call("apply_delete_accounts", change); await approve((await waiting())[0]);
  const done = await call("apply_delete_accounts", change);
  assert.equal(done.bad, false, done.text); assert.equal(done.data.deleted, 1); assert.equal(deletes.at(-1), "3000");
});

test("a single delete names the account in its confirmation, refuses a missing one, and checks it is gone", async () => {
  accounts.set("4000", { alias: ["4000"], first_name: "Front", display_name: "Desk" });
  const missing = await call("plan_delete_account", { domain: "one.example.com", account: "9999", reason: "single delete test" });
  assert.ok(missing.bad); assert.match(missing.text, /does not exist/);
  const made = await call("plan_delete_account", { domain: "one.example.com", account: "4000", reason: "single delete test" });
  assert.equal(made.bad, false, made.text);
  assert.equal(made.data.confirmationRequired, "DELETE ACCOUNT 4000 ON one.example.com");
  assert.equal(made.data.precondition?.type, "account-identity");
  assert.equal(made.data.preimage?.available, true);
});

test("exact_accounts keeps a name with commas as one account", async () => {
  accounts.set("7500,7501,7502", { alias: ["7500,7501,7502"], first_name: "Odd" });
  const exact = await call("plan_delete_accounts", { domain: "one.example.com", exact_accounts: ["7500,7501,7502"], reason: "remove misnamed test account" });
  assert.equal(exact.bad, false, exact.text);
  assert.equal(exact.data.count, 1); assert.equal(exact.data.accounts[0].account, "7500,7501,7502");
  const both = await call("plan_delete_accounts", { domain: "one.example.com", accounts: "1-2", exact_accounts: ["x"], reason: "bad call" });
  assert.ok(both.bad); assert.match(both.text, /either accounts/);
});

test("a single delete: wrong confirmation is refused, a used change id cannot run again, a swapped account is not deleted", async () => {
  accounts.set("4100", { alias: ["4100"], first_name: "Swap", display_name: "Me" });
  accounts.set("4101", { alias: ["4101"], first_name: "Replay", display_name: "Me" });
  // Wrong confirmation.
  const one = await call("plan_delete_account", { domain: "one.example.com", account: "4101", reason: "replay test" });
  const wrong = await call("apply_vodia_change", { change_id: one.data.changeId, confirmation: "DELETE ACCOUNT 4100 ON one.example.com" });
  assert.ok(wrong.bad); assert.match(wrong.text, /confirmation/i);
  // Replay: approve, run, run again.
  const right = { change_id: one.data.changeId, confirmation: one.data.confirmationRequired };
  const first = await call("apply_vodia_change", right);
  assert.match(first.text, /NOT DONE YET/, first.text); await approve((await waiting())[0]);
  const before = deletes.length;
  const done = await call("apply_vodia_change", right);
  assert.equal(done.bad, false, done.text); assert.equal(done.data.verification.accountGone, true);
  assert.match(done.text, /Checked afterwards: account \d+ no longer exists/); assert.doesNotMatch(done.text, /could not be read back/);
  assert.equal(deletes.length, before + 1);
  assert.ok((await call("apply_vodia_change", right)).bad); assert.equal(deletes.length, before + 1);
  // Swapped account: planned as one person, replaced by another with the same number.
  const two = await call("plan_delete_account", { domain: "one.example.com", account: "4100", reason: "swap test" });
  accounts.set("4100", { alias: ["4100"], first_name: "Someone", display_name: "Else" });
  const swapChange = { change_id: two.data.changeId, confirmation: two.data.confirmationRequired };
  const swapFirst = await call("apply_vodia_change", swapChange);
  if (/NOT DONE YET/.test(swapFirst.text)) await approve((await waiting())[0]);
  const swapped = await call("apply_vodia_change", swapChange);
  assert.ok(swapped.bad); assert.match(swapped.text, /different account/); assert.ok(accounts.has("4100"));
});

test("Ask-me for Deletes still asks when everyday changes are set to not ask", async () => {
  assert.equal((await web("/no-ask", { name: "changes", noAsk: true, proof: proof(PASSWORD) })).ok, true);
  accounts.set("4200", { alias: ["4200"], first_name: "Ask", display_name: "Me" });
  const made = await call("plan_delete_account", { domain: "one.example.com", account: "4200", reason: "ask test" });
  const first = await call("apply_vodia_change", { change_id: made.data.changeId, confirmation: made.data.confirmationRequired });
  assert.match(first.text, /NOT DONE YET/, first.text); assert.ok(accounts.has("4200"));
  await web("/no-ask", { name: "changes", noAsk: false });
});
