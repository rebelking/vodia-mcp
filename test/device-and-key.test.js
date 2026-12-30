// Four mistakes found while testing on a real PBX (December 30, 2026): a browser that signed off was counted as the
// desk phone being gone, quality alerts named a good MOS, and the agent test did not look at the key or the account type.
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readRegistrationHistory, diagnose } from "../diagnose-v1.js";
import { compareQuality } from "../watch-v1.js";
import { worstReasons, summarize } from "../quality-v1.js";
import { checkAgentKey } from "../openai-setup-v1.js";

const DAY = 86400, NIGHT = 1798174865, UUID = "00000000-0000-1000-8000-00000000AAAA";
const phone = (time, registered, port, extra = {}) => ({ time, registered, ua: "Grandstream GRP2615PRO 1.0.15.23", adr: `tcp:96.1.2.3:${port}`, contact: `<sip:2039@192.168.0.20:${port};transport=tcp>;reg-id=1;+sip.instance="<urn:uuid:${UUID}>"`, ...extra });
const browser = (time, registered, port, ip = "96.1.2.3") => ({ time, registered, ua: "Chrome/537.36 Macintosh/70.10", adr: `tls:${ip}:${port}`, contact: `<sip:2039@${ip}:${port};transport=tls;line=abc;wrtc=true>` });
// As on the real PBX: a nightly reboot, and a browser that signs off while the desk phone stays registered until the next night.
const nights = [0, 1, 2, 3].flatMap((n) => [phone(NIGHT + n * DAY, false, 100 + n), phone(NIGHT + n * DAY + 50, true, 101 + n)]);
const off = NIGHT + 3 * DAY - 26671;
const real = [phone(NIGHT - DAY / 2, true, 100), ...nights, browser(off - 13, true, 9000), browser(off, false, 9000)];
const ask = (rows, now = NIGHT + 4 * DAY) => diagnose({ symptom: "registration_drops", extension: "2039", registrations: [{}], history: readRegistrationHistory(rows, now), rebootPhones: true });

test("a browser that signs off is not the desk phone losing its registration", () => {
  const history = readRegistrationHistory(real, NIGHT + 4 * DAY);
  assert.equal(history.longest, 50); assert.equal(history.nightly.nights, 4);
  const closed = history.drops.find((d) => d.browser); assert.equal(closed.back, false, "the phone signing in is not the browser coming back"); assert.equal(closed.device, "Chrome/537.36 Macintosh/70.10");
  const result = ask(real);
  assert.equal(result.verdict, "unknown"); assert.match(result.headline, /No fault found/);
  const note = result.findings.find((f) => /web browser/.test(f.headline)); assert.equal(note.weight, 0); assert.match(note.headline, /signed off 1 time\./);
  assert.ok(!result.findings.some((f) => /dropped 1 other time/.test(f.headline)));
});

test("a real drop of the desk phone is still found, also while a browser signs in and out", () => {
  const at = NIGHT + 2 * DAY + 30000, rows = [...real, phone(at, false, 102), browser(at + 60, true, 9100), browser(at + 120, false, 9100), phone(at + 7200, true, 102)];
  const history = readRegistrationHistory(rows, NIGHT + 4 * DAY);
  assert.equal(history.drops.find((d) => d.at === at).seconds, 7200, "the browser signing in does not end the phone's outage");
  const drop = ask(rows).findings.find((f) => /dropped 1 other time/.test(f.headline)); assert.ok(drop); assert.match(drop.proof, /Grandstream GRP2615PRO gone for 2 h/);
});

test("a replaced phone counts as back, new firmware is the same phone, and history without device details works as before", () => {
  const swap = readRegistrationHistory([phone(1000, true, 1), phone(2000, false, 1), { time: 2600, registered: true, ua: "Yealink SIP-T54W 96.86", adr: "udp:96.1.2.3:5060" }], 900000);
  assert.deepEqual(swap.drops.map((d) => [d.seconds, d.back]), [[600, true]]);
  const row = (time, registered, ua) => ({ time, registered, ua, adr: "udp:96.1.2.3:5060" });
  const update = readRegistrationHistory([row(1, true, "Yealink SIP-T44W 108.86"), row(1000, false, "Yealink SIP-T44W 108.86"), row(1100, true, "Yealink SIP-T44W 108.87")], 900000);
  assert.deepEqual(update.drops.map((d) => [d.seconds, d.back]), [[100, true]]);
  const bare = readRegistrationHistory([{ time: 1, registered: false, adr: "udp:96.1.2.3:5060" }, { time: 86, registered: true, adr: "udp:96.1.2.3:5060" }], 900);
  assert.deepEqual(bare.drops.map((d) => [d.seconds, d.back]), [[85, true]]);
});

test("a laptop in another place doesn't mean the customer's address changed, but a phone that moves does", () => {
  assert.deepEqual(readRegistrationHistory([...real, browser(NIGHT + 5, true, 1, "73.9.9.9")]).publicIps, ["96.1.2.3"]);
  assert.deepEqual(readRegistrationHistory([phone(1, true, 1), phone(2, false, 1), phone(9, true, 1, { adr: "tcp:73.9.9.9:1" })]).publicIps, ["96.1.2.3", "73.9.9.9"]);
});

test("a quality alert gives the number that was bad, never a good MOS", () => {
  const leg = (why, mos) => ({ target: "extension 2004", kind: "extension", name: "2004", bad: true, mos, why }), memory = new Map();
  compareQuality(memory, "a.com", [], 1, 1000);
  const [issue] = compareQuality(memory, "a.com", [{ bad: true, legs: [leg(["45 ms jitter"], 4.2)] }, { bad: true, legs: [leg(["82.5 ms jitter"], 4.2)] }], 3, 2000);
  assert.equal(issue.detail, "2 bad-sounding calls in the last hour, at worst 82.5 ms jitter."); assert.doesNotMatch(issue.detail, /MOS/);
  assert.deepEqual(worstReasons(["MOS 3.1", "4% packet loss", "MOS 2.2", "11.5% packet loss", "450 ms delay"]), ["MOS 2.2", "11.5% packet loss", "450 ms delay"]);
  assert.deepEqual(summarize([{ bad: true, worstMos: 4.2, legs: [leg(["82.5 ms jitter"], 4.2)] }]).targets[0].why, ["82.5 ms jitter"]);
});

test("the key in an agent's own script is checked, and never repeated", async () => {
  const GOOD = "sk-proj-" + "Good1234567890abcdef", BAD = "sk-proj-" + "Gone1234567890abcdef", seen = [];
  const ai = createServer((req, res) => { const key = req.headers.authorization.slice(7); seen.push(key); res.writeHead(key === GOOD ? 200 : 401, { "content-type": "application/json" }); res.end(JSON.stringify(key === GOOD ? { id: "m" } : { error: { message: `Incorrect API key provided: ${key}` } })); });
  await new Promise((done) => ai.listen(0, "127.0.0.1", done)); process.env.VODIA_MCP_OPENAI_API = `http://127.0.0.1:${ai.address().port}/v1`;
  try {
    assert.equal((await checkAgentKey(GOOD, "gpt-realtime-2.1")).status, "ok");
    const bad = await checkAgentKey(BAD, "gpt-realtime-2.1"); assert.equal(bad.status, "refused"); assert.equal(JSON.stringify(bad).includes(BAD), false);
    assert.equal((await checkAgentKey(null, "m")).status, "unknown"); assert.equal((await checkAgentKey("AIza-another-provider-key-000000000000", "m")).status, "unknown");
    assert.deepEqual(seen, [GOOD, BAD], "a key of another provider is not sent to OpenAI");
  } finally { ai.close(); delete process.env.VODIA_MCP_OPENAI_API; }
});
