// Audio uploads to an auto attendant: the file goes up in pieces, the approval page shows what it is,
// the PBX gets the WAV itself (not JSON), and the slot is read back afterwards.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { proof, signInWithCode } from "./second-factor-helper.js";
import { join } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "vodia-audio-")), port = 37100 + (process.pid % 900), base = `http://127.0.0.1:${port}`;
const PASSWORD = "a long password";
const slots = {}, uploads = [];
let attendant = { wavfile: "", primary: "700" };
function wav(seconds = 1, rate = 8000) {
  const samples = Math.round(seconds * rate), data = Buffer.alloc(samples * 2);
  for (let i = 0; i < samples; i++) data.writeInt16LE(Math.round(Math.sin(i / 8) * 8000), i * 2);
  const head = Buffer.alloc(44);
  head.write("RIFF", 0); head.writeUInt32LE(36 + data.length, 4); head.write("WAVE", 8); head.write("fmt ", 12); head.writeUInt32LE(16, 16);
  head.writeUInt16LE(1, 20); head.writeUInt16LE(1, 22); head.writeUInt32LE(rate, 24); head.writeUInt32LE(rate * 2, 28); head.writeUInt16LE(2, 32); head.writeUInt16LE(16, 34);
  head.write("data", 36); head.writeUInt32LE(data.length, 40);
  return Buffer.concat([head, data]);
}
const pbx = createServer((req, res) => {
  const parts = []; req.on("data", (part) => parts.push(part)); req.on("end", () => {
    const at = new URL(req.url, "http://pbx"), path = decodeURIComponent(at.pathname);
    const slot = /^\/rest\/attendant\/700@one\.example\.com\/wave\/(\d)$/.exec(path);
    if (slot && req.method === "POST") { uploads.push({ type: req.headers["content-type"], bytes: Buffer.concat(parts) }); slots[slot[1]] = Buffer.concat(parts); return res.end(); }
    if (slot && req.method === "GET") { if (!slots[slot[1]]) { res.statusCode = 404; return res.end(); } res.setHeader("content-type", "audio/wav"); return res.end(slots[slot[1]]); }
    if (path === "/rest/attendant/700@one.example.com/settings") {
      if (req.method === "POST") attendant = { ...attendant, ...JSON.parse(Buffer.concat(parts).toString()) };
      res.setHeader("content-type", "application/json"); return res.end(JSON.stringify(attendant));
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


async function approveAndApply(made) {
  const change = { change_id: made.data.changeId, confirmation: made.data.confirmationRequired };
  const first = await call("apply_vodia_change", change);
  assert.match(first.text, /approve/i);
  const item = (await waiting()).at(-1);
  assert.ok(item, "an approval is waiting");
  await approve(item);
  return { item, done: await call("apply_vodia_change", change) };
}

test("a WAV sent in pieces is uploaded as audio and read back", async () => {
  const file = wav(3), text = file.toString("base64");
  const cut = 4000;
  let staged = await call("stage_audio_upload", { content: text.slice(0, cut), file_name: "Angie Greeting.wav" });
  assert.equal(staged.bad, false, staged.text);
  for (let at = cut; at < text.length; at += cut) {
    staged = await call("stage_audio_upload", { upload_id: staged.data.uploadId, content: text.slice(at, at + cut), done: at + cut >= text.length });
    assert.equal(staged.bad, false, staged.text);
  }
  assert.equal(staged.data.done, true); assert.equal(staged.data.wav.telephone, true); assert.equal(staged.data.wav.seconds, 3);
  const made = await call("plan_upload_attendant_audio", { domain: "one.example.com", attendant: "700", slot: 0, upload_id: staged.data.uploadId, reason: "test greeting" });
  assert.equal(made.bad, false, made.text);
  assert.equal(made.data.request.body.file, "Angie Greeting.wav");
  assert.equal(JSON.stringify(made.data).includes(text.slice(100, 200)), false, "the plan does not echo the audio back");
  const { item, done } = await approveAndApply(made);
  assert.ok(JSON.stringify(item).includes("Angie Greeting.wav"), "the approval page names the file");
  assert.equal(done.bad, false, done.text);
  assert.match(done.text, /slot 0 of attendant 700 now holds the same file/);
  assert.equal(uploads.at(-1).type, "audio/wav");
  assert.ok(uploads.at(-1).bytes.equals(file), "the PBX got the WAV bytes, not JSON");
});

test("a small file can go straight into the plan", async () => {
  const file = wav(0.5);
  const made = await call("plan_upload_attendant_audio", { domain: "one.example.com", attendant: "700", slot: 2, audio_base64: file.toString("base64"), reason: "test prompt" });
  assert.equal(made.bad, false, made.text);
  const { done } = await approveAndApply(made);
  assert.equal(done.bad, false, done.text);
  assert.ok(slots["2"].equals(file));
});

test("with Sensitive settings off, an upload cannot be planned", async () => {
  await web("/permissions", { name: "sensitive", on: false, proof: proof(PASSWORD) });
  const made = await call("plan_upload_attendant_audio", { domain: "one.example.com", attendant: "700", audio_base64: wav(0.2).toString("base64"), reason: "test" });
  await web("/permissions", { name: "sensitive", on: true, proof: proof(PASSWORD) });
  assert.ok(made.bad); assert.match(made.text, /Sensitive settings/);
});

test("a file that is not WAV is refused before planning", async () => {
  const made = await call("plan_upload_attendant_audio", { domain: "one.example.com", attendant: "700", audio_base64: Buffer.from("not audio at all, just text").toString("base64"), reason: "test" });
  assert.ok(made.bad); assert.match(made.text, /not a WAV file/);
});

test("a WAV in another format is allowed with a note", async () => {
  const made = await call("plan_upload_attendant_audio", { domain: "one.example.com", attendant: "700", slot: 3, audio_base64: wav(0.2, 16000).toString("base64"), reason: "test" });
  assert.equal(made.bad, false, made.text); assert.match(made.text, /16000 Hz/);
});

test("a text greeting is set, and the greeting check reads it back", async () => {
  const words = "Thank you for calling Angie's Bakery! Press 1 for orders.";
  const made = await call("plan_set_attendant_greeting_text", { domain: "one.example.com", attendant: "700", text: words, reason: "test tts" });
  assert.equal(made.bad, false, made.text);
  const { done } = await approveAndApply(made);
  assert.equal(done.bad, false, done.text);
  assert.equal(attendant.wavfile, `$s/en/${Buffer.from(words).toString("base64")}`);
  const seen = await call("get_attendant_greeting", { domain: "one.example.com", attendant: "700" });
  assert.equal(seen.bad, false, seen.text);
  assert.equal(seen.data.greetingText, words); assert.equal(seen.data.language, "en");
  assert.equal(seen.data.welcomeWav.uploaded, true); assert.equal(seen.data.welcomeWav.seconds, 3);
  assert.match(seen.text, /text to speech \(en\)/);
});
