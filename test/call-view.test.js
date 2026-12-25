// One call from the PBX's own record: what happened, how it sounded, and nothing secret in the log or the trace.
import test from "node:test";
import assert from "node:assert/strict";
import { readCallRecord } from "../call-view-v1.js";
import { parseQuality, rateLeg } from "../quality-v1.js";
import { redactSensitive } from "../redact.js";
import { callRecord } from "./call-record-helper.js";

test("an answered call: names, times, quality, and who hung up", () => {
  const call = readCallRecord(callRecord({ talked: 200 }));
  assert.deepEqual([call.from.name, call.to.name, call.to.number], ["Ana Reyes", "Ben Ito", "202"]);
  assert.equal(call.waited, 4); assert.equal(call.talked, 200); assert.equal(call.mos, 4.2); assert.equal(call.bad, false);
  assert.equal(call.hungUp, "Ana Reyes");
  assert.deepEqual(call.legs.map((leg) => [leg.name, leg.codec, leg.media, leg.packets, leg.quality.jitterMs]), [["Ana Reyes", "PCMU", "198.51.100.21:33520", 10000, 1.9], ["Ben Ito", "PCMU", "198.51.100.22:33520", 10000, 1.9]]);
  assert.equal(call.steps[1].name, "Ben Ito"); assert.equal(call.steps[1].talk, 200);
  assert.equal(call.messages.length, 12); assert.equal(call.messages[0].sent, true); assert.equal(call.messages[1].sent, false);
  assert.deepEqual(call.messages.map((m) => m.at), call.messages.map((m) => m.at).sort((a, b) => a - b));
  assert.equal(call.events.filter((line) => line.repeat).length, 39); assert.equal(call.events[0].at, 0);
});
test("logins, sound keys and pressed keys never leave the server", () => {
  const text = JSON.stringify(readCallRecord(callRecord()));
  assert.doesNotMatch(text, /topsecret|c2VjcmV0|1234/); assert.match(text, /DTMF \[hidden\]/);
});
test("a call nobody answered, and a record with almost nothing in it", () => {
  const call = readCallRecord(callRecord({ answered: false }));
  assert.equal(call.answered, false); assert.equal(call.talked, 0); assert.equal(call.mos, null); assert.equal(call.hungUp, null);
  const bare = readCallRecord({ start: "100", from: "sip:anonymous@x", to: "" });
  assert.equal(bare.from.number, "anonymous"); assert.deepEqual([bare.legs, bare.messages, bare.events, bare.steps, bare.recordings], [[], [], [], [], []]);
});
test("the PBX counts its own jitter in sound samples", () => {
  const report = (pd, sr, jitter) => rateLeg(parseQuality(`VQSessionReport\r\nLocalMetrics:\r\nSessionDesc:PT=0 PD=${pd} SR=${sr}\r\nDelay:RTD=14 ESD=0 IAJ=${jitter}\r\nQualityEst:MOSLQ=4.2 MOSCQ=4.2\r\n`));
  assert.equal(report("PCMU", 8000, 15).jitterMs, 1.9); assert.equal(report("PCMA", 8000, 41).bad, false);
  assert.equal(report("PCMU", 8000, 400).jitterMs, 50); assert.equal(report("PCMU", 8000, 400).bad, true);
  assert.equal(report("G722", 16000, 80).jitterMs, 10); assert.equal(report("OPUS", 48000, 480).jitterMs, 10);
});
test("a login inside a SIP trace hides that login, not the whole trace", () => {
  const { packets } = redactSensitive(callRecord()).extensionlegs[0];
  assert.match(packets, /180 Ringing/); assert.match(packets, /BYE sip:/); assert.doesNotMatch(packets, /topsecret|c2VjcmV0/);
  assert.equal(readCallRecord(redactSensitive(callRecord())).messages.length, 12);
  // A login that runs over two lines, and one that is not on its own header line.
  assert.doesNotMatch(redactSensitive("INVITE sip:1@x SIP/2.0\r\nAuthorization: Digest username=\"1\",\r\n response=\"topsecret\"\r\nTo: 1\r\n"), /topsecret/);
  assert.equal(redactSensitive("INVITE sip:1@x SIP/2.0\r\nX-Other: Bearer abcdefgh12345\r\n"), "[REDACTED]");
  assert.equal(redactSensitive("Authorization: Bearer abcdefgh12345"), "[REDACTED]");
});
