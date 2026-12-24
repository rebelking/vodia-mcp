// Removing a phone, and moving one to another tenant, against a pretend PBX that keeps a phone on one tenant only.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { proof, signInWithCode } from "./second-factor-helper.js";

const dir = mkdtempSync(join(tmpdir(), "vodia-phone-")), port = 38300 + (process.pid % 700), base = `http://127.0.0.1:${port}`, PASSWORD = "a long password";
const A = "one.example.com", B = "two.example.com", MAC = "249AD8000001", SERIAL = "201213F1000SECRET";
const macs = { [A]: { [MAC]: { address: MAC, extensions: ["2346"], vendor: "Yealink", model: "T44W", pin: SERIAL, name: "Desk", siptrans: "", prov_t38: "" } }, [B]: {} }, seen = [];
let refuseB = false, ignoreRemove = false;
const pbx = createServer((req, res) => {
  const parts = []; req.on("data", (p) => parts.push(p)); req.on("end", () => {
    const at = new URL(req.url, "http://pbx"), path = decodeURIComponent(at.pathname), post = req.method === "POST", sent = post ? JSON.parse(Buffer.concat(parts).toString() || "{}") : null, send = (data, status = 200) => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(data)); };
    if (path.endsWith("/system/domains")) return send({ 1: { name: A }, 2: { name: B } });
    const tenant = /^\/rest\/domain\/([^/]+)\//.exec(path)?.[1];
    if (path === `/rest/domain/${tenant}/macs`) {
      if (post) { seen.push({ tenant, ...sent }); if (sent.password === false && !ignoreRemove) delete macs[tenant][sent.mac]; return send(true); }
      const adr = at.searchParams.get("adr"); return adr ? macs[tenant][adr] ? send(macs[tenant][adr]) : send({}, 404) : send(Object.values(macs[tenant]));
    }
    if (post && path === "/rest/system/prov_phones") {
      if (Object.values(macs).some((list) => list[sent.mac]) || (refuseB && sent.domain === B)) return send(false);
      const { mac, extension, domain, ...rest } = sent; macs[domain][mac] = { address: mac, extensions: [extension], ...rest }; return send(true);
    }
    if (path === `/rest/domain/${B}/user_settings/9999`) return send({}, 404);
    if (path.endsWith("/button_templates")) return send([{ vendor: "Yealink", model: ["T44W"] }]);
    send({});
  });
});
let env, server, admin, cookie, csrf; const everything = [];
const cli = (...args) => execFileSync(process.execPath, ["auth-cli.js", ...args], { env: { ...env, VODIA_BOOTSTRAP_PASSWORD: PASSWORD }, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
const web = async (path, data) => { const reply = await fetch(base + "/setup-api" + path, { method: data ? "POST" : "GET", headers: { "content-type": "application/json", origin: base, cookie: cookie || "", "x-setup-csrf": csrf || "" }, ...(data ? { body: JSON.stringify(data) } : {}) }); return { cookie: reply.headers.get("set-cookie"), ...(await reply.json()) }; };
async function call(name, args) {
  const reply = await fetch(base + "/mcp-admin", { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${admin}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }) });
  const raw = await reply.text(), result = JSON.parse(raw.startsWith("{") ? raw : raw.split("\n").find((l) => l.startsWith("data: ")).slice(6)).result; everything.push(JSON.stringify(result));
  return { bad: Boolean(result.isError), text: result.content.map((i) => i.text).join("\n"), data: result.structuredContent?.data };
}
async function run(made) {
  assert.equal(made.bad, false, made.text); const args = { change_id: made.data.changeId, confirmation: made.data.requiredConfirmation };
  assert.match((await call("apply_maintenance_change", args)).text, /NOT DONE YET/);
  const item = (await web("/approvals")).waiting.at(-1); everything.push(JSON.stringify(item)); await web("/approvals/decide", { id: item.id, seal: item.seal, yes: true, proof: proof(PASSWORD) });
  let done; do { done = await call("apply_maintenance_change", args); } while (/STILL APPLYING/.test(done.text)); return done;
}
const move = (more = {}) => call("plan_move_phone", { mac: "24:9A:D8:00:00:01", to_domain: B, to_extension: "2004", reason: "test", ...more });
test.before(async () => {
  await new Promise((d) => pbx.listen(0, "127.0.0.1", d));
  env = { PATH: process.env.PATH, PUBLIC_BASE_URL: base, PORT: String(port), DB_PATH: join(dir, "auth.db"), SESSION_SECRET: "x".repeat(40), ADMIN_TOKEN: "admin-token", MCP_BEARER_TOKEN: "local-token", VODIA_ADMIN_PROFILE: "full", VODIA_URL: `http://127.0.0.1:${pbx.address().port}`, VODIA_USER: "u", VODIA_PASS: "p", VODIA_PROVIDER_CONNECTION_STORE: join(dir, "p.enc"), VODIA_PROVIDER_CONNECTION_KEY_FILE: join(dir, "p.key"), VODIA_LEARNING_STORE: join(dir, "l.json"), VODIA_MSP_AUTHZ_DB: join(dir, "m.db") };
  server = spawn(process.execPath, ["http.js"], { env, stdio: "ignore" });
  for (let i = 0; ; i++) { try { if ((await fetch(`${base}/health`)).ok) break; } catch {} if (i > 100) throw new Error("server did not start"); await new Promise((d) => setTimeout(d, 100)); }
  admin = /"(?:token|pat|value)":\s*"([^"]+)"/.exec(cli("create-pat", "--user-id", JSON.parse(cli("create-admin", "--email", "owner@example.com", "--name", "Owner")).id, "--name", "t", "--scopes", "mcp:read,mcp:admin"))[1];
  const signedIn = await signInWithCode(web, { email: "owner@example.com", password: PASSWORD }); cookie = signedIn.cookie.split(";")[0]; csrf = signedIn.csrf;
  await web("/changes", { on: true, proof: proof(PASSWORD) });
});
test.after(() => { server.kill(); pbx.close(); rmSync(dir, { recursive: true, force: true }); });

test("adding a phone that is on another tenant says where it is, before anything is sent", async () => {
  const no = await call("plan_provision_mac", { domain: B, mac: MAC, vendor: "Yealink", model: "T44W", extension: "2004", serial_number: SERIAL, reason: "test" });
  assert.ok(no.bad); assert.match(no.text, /belongs to 2346 on one\.example\.com/); assert.match(no.text, /plan_move_phone/); everything.length = 0;
});
test("moving needs the Deletes switch, an extension that exists, and a phone that is somewhere", async () => {
  assert.match((await move()).text, /"Deletes" switch is off/); await web("/permissions", { name: "deletes", on: true, proof: proof(PASSWORD) });
  assert.match((await move({ to_extension: "9999" })).text, /9999 does not exist/); assert.match((await move({ mac: "249AD8000099" })).text, /on no tenant/); assert.equal(seen.length, 0);
});
test("a refused move puts the phone back as it was", async () => {
  refuseB = true; const failed = await run(await move()); refuseB = false;
  assert.ok(failed.bad); assert.match(failed.text, /put back with 2346 on one\.example\.com/); assert.deepEqual(macs[A][MAC].extensions, ["2346"]); assert.equal(macs[A][MAC].pin, SERIAL); assert.equal(macs[A][MAC].name, "Desk");
  ignoreRemove = true; const stuck = await run(await move()); ignoreRemove = false; assert.ok(stuck.bad); assert.match(stuck.text, /was not moved/); assert.ok(macs[A][MAC]);
});
test("a phone moves in one approved step, with its model and serial number, and the serial is never shown", async () => {
  const done = await run(await move()); assert.equal(done.bad, false, done.text); assert.match(done.text, /belongs to 2004 on two\.example\.com/);
  assert.equal(macs[A][MAC], undefined); assert.deepEqual([macs[B][MAC].extensions, macs[B][MAC].model, macs[B][MAC].pin], [["2004"], "T44W", SERIAL]);
  assert.deepEqual(seen.at(-1), { tenant: A, mac: MAC, password: false }); assert.ok(!everything.join("").includes(SERIAL));
  assert.match((await move()).text, /already on two/);
});
test("removing says where a phone really is, and checks that it is gone", async () => {
  assert.match((await call("plan_remove_phone", { domain: A, mac: MAC, reason: "test" })).text, /it is on two\.example\.com, with 2004/);
  const done = await run(await call("plan_remove_phone", { domain: B, mac: MAC, reason: "test" })); assert.equal(done.bad, false, done.text); assert.equal(macs[B][MAC], undefined);
});
