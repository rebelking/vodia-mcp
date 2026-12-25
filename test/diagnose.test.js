// Phone diagnosis: finds where a problem is from registrations, history, call quality and a capture.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { proof, signInWithCode } from "./second-factor-helper.js";
import { readRegistrations, readRegistrationHistory, readCall, readCapture, diagnose } from "../diagnose-v1.js";

// A classic PCAP with Ethernet, IPv4 and UDP around each SIP message.
function pcap(messages) {
  const head = Buffer.alloc(24); head.writeUInt32LE(0xa1b2c3d4, 0); head.writeUInt16LE(2, 4); head.writeUInt16LE(4, 6); head.writeUInt32LE(65535, 16); head.writeUInt32LE(1, 20);
  const parts = [head];
  messages.forEach(({ src, dst, text }, i) => {
    const sip = Buffer.from(text.replace(/\n/g, "\r\n"), "latin1");
    const udp = Buffer.alloc(8); udp.writeUInt16BE(5060, 0); udp.writeUInt16BE(5060, 2); udp.writeUInt16BE(8 + sip.length, 4);
    const ip = Buffer.alloc(20); ip[0] = 0x45; ip[9] = 17; ip.writeUInt16BE(20 + 8 + sip.length, 2);
    src.split(".").forEach((n, k) => { ip[12 + k] = Number(n); }); dst.split(".").forEach((n, k) => { ip[16 + k] = Number(n); });
    const eth = Buffer.alloc(14); eth.writeUInt16BE(0x0800, 12);
    const frame = Buffer.concat([eth, ip, udp, sip]);
    const rec = Buffer.alloc(16); rec.writeUInt32LE(1797000000 + i, 0); rec.writeUInt32LE(frame.length, 8); rec.writeUInt32LE(frame.length, 12);
    parts.push(rec, frame);
  });
  return Buffer.concat(parts);
}
const sdp = (ip) => `v=0\no=- 1 1 IN IP4 ${ip}\ns=-\nc=IN IP4 ${ip}\nt=0 0\nm=audio 12000 RTP/AVP 0\na=sendrecv\n`;
const invite = `INVITE sip:200@pbx SIP/2.0\nVia: SIP/2.0/UDP 192.168.1.20:5060\nCall-ID: abc\nCSeq: 1 INVITE\nContact: <sip:204@192.168.1.20:5060>\nUser-Agent: Yealink SIP-T54W\nContent-Length: ${sdp("192.168.1.20").length + 7}\n\n${sdp("192.168.1.20")}`;
const ok = `SIP/2.0 200 OK\nCall-ID: abc\nCSeq: 1 INVITE\nServer: Vodia-PBX/70.3\nContent-Length: 0\n\n`;
const ONE_WAY = pcap([{ src: "96.1.2.3", dst: "52.0.0.9", text: invite }, { src: "52.0.0.9", dst: "96.1.2.3", text: ok }, { src: "96.1.2.3", dst: "52.0.0.9", text: "ACK sip:200@pbx SIP/2.0\nCall-ID: abc\nCSeq: 1 ACK\n\n" }]);
const NO_ACK = pcap([{ src: "96.1.2.3", dst: "52.0.0.9", text: invite }, { src: "52.0.0.9", dst: "96.1.2.3", text: ok }, { src: "52.0.0.9", dst: "96.1.2.3", text: ok }, { src: "52.0.0.9", dst: "96.1.2.3", text: ok }, { src: "52.0.0.9", dst: "96.1.2.3", text: "BYE sip:204@96.1.2.3 SIP/2.0\nCall-ID: abc\nCSeq: 2 BYE\nUser-Agent: Vodia-PBX/70.3\nReason: SIP;cause=408\n\n" }]);
const quality = (mos, loss) => `VQSessionReport: CallTerm\r\nLocalMetrics:\r\nQualityEst:MOSLQ=${mos}\r\nPacketLoss:NLR=${loss}\r\n`;

test("a capture with a private audio address points at the customer's network", () => {
  const capture = readCapture(ONE_WAY);
  assert.equal(capture.length, 3); assert.equal(capture[0].src, "96.1.2.3"); assert.equal(capture[0].sdpIp, "192.168.1.20");
  const result = diagnose({ symptom: "one_way_audio", extension: "204", capture });
  assert.equal(result.verdict, "customer network"); assert.equal(result.confidence, "high");
  assert.match(result.findings[0].headline, /private address/); assert.match(result.findings[0].proof, /c=IN IP4 192\.168\.1\.20/);
});

test("a 200 OK that is never acknowledged and calls that end at 32 seconds point at NAT", () => {
  const calls = [readCall({ id: 1, start: 100, connect: 102, end: 134 }), readCall({ id: 2, start: 200, connect: 201, end: 233 }), readCall({ id: 3, start: 300, connect: 301, end: 400 })];
  const result = diagnose({ symptom: "dropped_calls", extension: "204", calls, capture: readCapture(NO_ACK) });
  assert.equal(result.verdict, "customer network");
  assert.ok(result.findings.some((f) => /32 seconds/.test(f.headline)));
  assert.ok(result.findings.some((f) => /never acknowledged/.test(f.headline)));
  assert.ok(result.findings.some((f) => /hung up by the PBX/.test(f.headline) && /408/.test(f.proof)));
});

test("bad quality on the trunk side only points at the carrier, on the phone side only at the customer's network", () => {
  const legs = (extMos, trunkMos) => ({ id: 9, start: 1, connect: 2, end: 90, extensionlegs: [{ extension: "204", quality: quality(extMos, 0) }], trunklegs: [{ trunk: "Telnyx", quality: quality(trunkMos, trunkMos < 3 ? 8 : 0) }] });
  assert.equal(diagnose({ symptom: "bad_quality", extension: "204", calls: [readCall(legs(4.3, 2.4))] }).verdict, "carrier");
  assert.equal(diagnose({ symptom: "bad_quality", extension: "204", calls: [readCall(legs(2.4, 4.3))] }).verdict, "customer network");
});

test("registration drops at the same time every day look like a scheduled restart", () => {
  const day = 86400, base = 1797000000, rows = [];
  for (let d = 0; d < 4; d++) rows.push({ time: base + d * day, registered: false, adr: "udp:96.1.2.3:5060" }, { time: base + d * day + 85, registered: true, adr: "udp:96.1.2.3:5060" });
  const history = readRegistrationHistory(rows, base + 5 * day);
  assert.equal(history.daily, true); assert.equal(history.drops.length, 4);
  const regs = readRegistrations([{ user: "204", contact: "<sip:204@192.168.1.20:5060>", adr: "udp:96.1.2.3:5060", ua: "Yealink" }], "204");
  assert.equal(regs[0].behindNat, true);
  const result = diagnose({ symptom: "registration_drops", extension: "204", registrations: regs, history });
  assert.equal(result.verdict, "phone"); assert.ok(result.findings.some((f) => /every day/.test(f.headline)));
});

// The real pattern seen on a test PBX: four short drops at 05:01 UTC, plus a long one in the daytime.
const NIGHT = 1797570063, DAY = 86400;
const nightsPlusDay = (seconds = 101) => [...[0, 1, 2, 3].map((n) => [NIGHT + n * (DAY - 1), seconds]), [1797873165, 8633]]
  .flatMap(([at, gone]) => [{ time: at, registered: false, adr: "tcp:96.1.2.3:34093" }, { time: at + gone, registered: true, adr: "tcp:96.1.2.3:34093" }]);

test("a daytime drop does not hide the nightly pattern, and the nightly reboot is not blamed on the customer", () => {
  const history = readRegistrationHistory(nightsPlusDay(), 1797890000);
  assert.equal(history.daily, true); assert.equal(history.nightly.nights, 4); assert.equal(history.nightly.short, true);
  const on = diagnose({ symptom: "registration_drops", extension: "2022", registrations: [{}], history, rebootPhones: true, tz: "EDT", others: { checked: 2, together: 2 } });
  const reboot = on.findings.find((f) => /nightly phone reboot/.test(f.headline));
  assert.equal(reboot.weight, 0); assert.match(reboot.headline, /12:01 AM tenant time \(05:01 UTC\)/); assert.match(reboot.proof, /2 of 2 other phones/);
  assert.equal(on.nightlyReboot, true);
  const real = on.findings.find((f) => /dropped 1 other time /.test(f.headline));
  assert.ok(real, "the daytime drop is still reported"); assert.equal(real.weight, 2); assert.match(real.headline, /2\.4 h/); assert.doesNotMatch(real.proof, /05:01/);
});

test("only nightly reboot drops: no fault found; with the setting off or unknown the PBX is not named", () => {
  const history = readRegistrationHistory(nightsPlusDay().slice(0, 8), 1797890000);
  const regs = readRegistrations([{ user: "2022", contact: "<sip:2022@192.168.1.22:34451;transport=Tcp>", adr: "tcp:96.1.2.3:34451", ua: "snom" }], "2022");
  const on = diagnose({ symptom: "registration_drops", extension: "2022", registrations: regs, history, rebootPhones: true });
  assert.equal(on.verdict, "unknown"); assert.equal(on.confidence, "none"); assert.match(on.headline, /No fault found/);
  for (const rebootPhones of [false, null]) {
    const off = diagnose({ symptom: "registration_drops", extension: "2022", registrations: regs, history, rebootPhones });
    assert.equal(off.verdict, "phone"); assert.equal(off.nightlyReboot, false);
    assert.ok(off.findings.every((f) => !/PBX's own/.test(f.headline)));
  }
  // An hour-long nightly outage is not a phone reboot, whatever the setting says.
  const long = diagnose({ symptom: "registration_drops", extension: "2022", registrations: regs, history: readRegistrationHistory(nightsPlusDay(3600).slice(0, 8), 1797890000), rebootPhones: true });
  assert.equal(long.verdict, "customer network"); assert.equal(long.nightlyReboot, false);
});

test("two nights, or drops all day long, are not a nightly pattern", () => {
  assert.equal(readRegistrationHistory(nightsPlusDay().slice(0, 4), 1797890000).daily, false);
  const flapping = Array.from({ length: 400 }, (_, i) => [{ time: NIGHT + i * 900, registered: false, adr: "udp:96.1.2.3:5060" }, { time: NIGHT + i * 900 + 60, registered: true, adr: "udp:96.1.2.3:5060" }]).flat();
  assert.equal(readRegistrationHistory(flapping, NIGHT + 400 * 900).daily, false);
});

test("with no evidence it says so and asks for a capture", () => {
  const result = diagnose({ symptom: "one_way_audio", extension: "204", registrations: readRegistrations([{ user: "204", contact: "<sip:204@96.1.2.3:5061;transport=tls>", adr: "tls:96.1.2.3:5061" }], "204") });
  assert.equal(result.verdict, "unknown"); assert.match(result.needMore[0], /packet capture/);
});

const dir = mkdtempSync(join(tmpdir(), "vodia-diag-")), port = 39900 + (process.pid % 600), base = `http://127.0.0.1:${port}`;
const PASSWORD = "a long password";
const pbx = createServer((req, res) => {
  const parts = []; req.on("data", (part) => parts.push(part)); req.on("end", () => {
    const at = new URL(req.url, "http://pbx"), path = decodeURIComponent(at.pathname);
    if (path === "/rest/system/pcap") { res.setHeader("content-type", "application/vnd.tcpdump.pcap"); return res.end(ONE_WAY); }
    res.setHeader("content-type", "application/json");
    if (path === "/rest/domain/one.example.com/registrations") return res.end(JSON.stringify([{ user: "204", ua: "Yealink SIP-T54W", contact: "<sip:204@192.168.1.20:5060>", adr: "udp:96.1.2.3:5060" }]));
    if (/^\/rest\/user\/20[56]@one\.example\.com\/reghist$/.test(path)) return res.end(JSON.stringify(nightsPlusDay()));
    if (path === "/rest/domain/two.example.com/registrations") return res.end(JSON.stringify(["205", "206"].map((user) => ({ user, ua: "snom", contact: `<sip:${user}@192.168.1.20:5060>`, adr: "tcp:96.1.2.3:5060" }))));
    if (/^\/rest\/user\/20[56]@two\.example\.com\/reghist$/.test(path)) return res.end(JSON.stringify(nightsPlusDay().slice(0, 8)));
    if (path === "/rest/domain/two.example.com/settings") return res.end(JSON.stringify({ reboot_phones: "true", tz: "EDT", email_pass: "do-not-show" }));
    if (path === "/rest/user/204@one.example.com/reghist") return res.end(JSON.stringify([{ time: 1797000000, registered: true, adr: "udp:96.1.2.3:5060" }]));
    if (path === "/rest/domain/one.example.com/cdrs") return res.end(JSON.stringify([{ id: 77, call_id: "abc", pcap: true, extensions: ["204"], start: "100", connect: "101", end: "160" }]));
    if (path === "/rest/domain/one.example.com/cdr") return res.end(JSON.stringify({ id: 77, call_id: "abc", start: "100", connect: "101", end: "160", extensionlegs: [{ extension: "204" }], trunklegs: [] }));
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



test("the diagnosis tool reads the PBX and the capture and names the customer's network", async () => {
  const seen = await call("diagnose_phone_problem", { domain: "one.example.com", extension: "204", symptom: "one_way_audio" });
  assert.equal(seen.bad, false, seen.text);
  assert.equal(seen.data.verdict, "customer network");
  assert.equal(seen.data.capturedCall, 77);
  assert.ok(seen.data.sources.includes("capture"));
  assert.match(seen.text, /customer network/);
});

test("without an extension the diagnosis tool compares every phone, and says so when there is nothing to compare", async () => {
  const seen = await call("diagnose_phone_problem", { domain: "one.example.com" });
  assert.equal(seen.bad, false, seen.text);
  assert.equal(seen.data.where, "unknown"); assert.match(seen.text, /None of the latest calls lasted 5 seconds or more/);
});

test("the diagnosis tool reads reboot_phones and the other phones before it blames anyone", async () => {
  const seen = await call("diagnose_phone_problem", { domain: "two.example.com", extension: "205", symptom: "registration_drops" });
  assert.equal(seen.bad, false, seen.text);
  assert.equal(seen.data.nightlyReboot, true); assert.match(seen.text, /No fault found/);
  assert.deepEqual(seen.data.history.nightly.otherPhones, { checked: 1, together: 1 });
  assert.doesNotMatch(JSON.stringify(seen.data) + seen.text, /do-not-show/);
});

test("one unexplained drop is low confidence; a second one, or a changed address, is not", () => {
  const regs = readRegistrations([{ user: "2022", contact: "<sip:2022@192.168.1.22:34451;transport=Tcp>", adr: "tcp:96.1.2.3:34451", ua: "snom" }], "2022");
  const ask = (rows) => diagnose({ symptom: "registration_drops", extension: "2022", registrations: regs, history: readRegistrationHistory(rows, 1797990000), rebootPhones: true, others: { checked: 1, together: 1 } });
  const one = ask(nightsPlusDay());
  assert.equal(one.confidence, "low"); assert.match(one.headline, /One unexplained drop/); assert.doesNotMatch(one.headline, /not the Vodia PBX/);
  assert.match(one.findings[0].fix, /unplugged/);
  const again = (adr) => [...nightsPlusDay(), { time: 1797900000, registered: false, adr: "tcp:96.1.2.3:34093" }, { time: 1797903000, registered: true, adr }];
  const two = ask(again("tcp:96.1.2.3:34093"));
  assert.equal(two.confidence, "high"); assert.match(two.headline, /customer network/);
  assert.notEqual(ask(again("tcp:96.9.9.9:34093")).confidence, "low");
});
