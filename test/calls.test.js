import test from "node:test";
import assert from "node:assert/strict";
import { resolveCallRecordId } from "../calls.js";
import { parseSipFromPcap, summarizeSipDialog } from "../pcap.js";

// Same layout as a capture saved by the PBX: Linux cooked header, IPv4, UDP, then SIP or audio.
function pbxCapture(payloads) {
  const file = Buffer.alloc(24);
  file.writeUInt32LE(0xa1b2c3d4, 0); file.writeUInt16LE(2, 4); file.writeUInt16LE(4, 6); file.writeUInt32LE(65535, 16); file.writeUInt32LE(113, 20);
  return Buffer.concat([file, ...payloads.flatMap((payload, index) => {
    const data = Buffer.isBuffer(payload) ? payload : Buffer.from(payload, "latin1");
    const cooked = Buffer.from("00000001000600000000000000000800", "hex");
    const ip = Buffer.alloc(20); ip[0] = 0x45; ip.writeUInt16BE(28 + data.length, 2); ip[6] = 0x40; ip[8] = 64; ip[9] = 17;
    const udp = Buffer.alloc(8); udp.writeUInt16BE(5060, 0); udp.writeUInt16BE(5060, 2); udp.writeUInt16BE(8 + data.length, 4); udp.write("OK", 6, "latin1");
    const packet = Buffer.concat([cooked, ip, udp, data]), head = Buffer.alloc(16);
    head.writeUInt32LE(1_796_000_000 + index, 0); head.writeUInt32LE(packet.length, 8); head.writeUInt32LE(packet.length, 12);
    return [head, packet];
  })]);
}
const headers = (cseq) => `Call-ID: a1@pbx\r\nCSeq: ${cseq}\r\n`;
const key = "eOQGCUZNvNiLSQ4Ark7cA37BAq5VjUuMlwMsNOq4";
const sdp = `v=0\r\nm=audio 51002 RTP/SAVP 0\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:${key}\r\n`;
const capture = pbxCapture([
  `INVITE sip:2019@pbx.example.com SIP/2.0\r\n${headers("1 INVITE")}Authorization: Digest response="secret"\r\nContent-Length: ${sdp.length}\r\n\r\n${sdp}`,
  `SIP/2.0 100 Trying\r\n${headers("1 INVITE")}Content-Length: 0\r\n\r\n`,
  Buffer.concat([Buffer.from("8008ad46", "hex"), Buffer.alloc(168, 0xd5)]),
  `PRACK sip:2011@192.0.2.1 SIP/2.0\r\n${headers("2 PRACK")}Content-Length: 0\r\n\r\n`,
  `CANCEL sip:2019@pbx.example.com SIP/2.0\r\n${headers("1 CANCEL")}Content-Length: 0\r\n\r\n`,
  `SIP/2.0 487 Request Terminated\r\n${headers("1 INVITE")}Content-Length: 0\r\n\r\n`,
]);

test("reads SIP messages behind network headers and skips audio", () => {
  const messages = parseSipFromPcap(capture);
  assert.deepEqual(messages.map((message) => message.startLine.split(" ").slice(0, 2).join(" ")),
    ["INVITE sip:2019@pbx.example.com", "SIP/2.0 100", "PRACK sip:2011@192.0.2.1", "CANCEL sip:2019@pbx.example.com", "SIP/2.0 487"]);
  assert.ok(messages.every((message) => message.callId === "a1@pbx"));
  assert.equal(summarizeSipDialog(messages).finalFailure.code, 487);
});
test("hides passwords and audio keys, also when SDP is included", () => {
  const raw = parseSipFromPcap(capture, { includeSdp: true })[0].raw;
  assert.ok(raw.includes("m=audio") && raw.includes("inline:[REDACTED]"));
  assert.ok(!raw.includes(key) && !raw.includes("secret"));
});
test("finds the record number for a Call-ID", async () => {
  const pages = { 1: Array.from({ length: 500 }, (_, i) => ({ id: 900 - i, call_id: `x${i}@pbx` })), 2: [{ id: 7, call_id: "0_27@192.0.2.9" }] }, asked = [];
  const fetchPage = async ({ page }) => { asked.push(page); return pages[page] || []; };
  assert.equal(await resolveCallRecordId({ domain: "d", callId: "0_27@192.0.2.9", fetchPage }), "7");
  assert.deepEqual(asked, [1, 2]);
  assert.equal(await resolveCallRecordId({ domain: "d", callId: "3672", fetchPage }), "3672");
  assert.deepEqual(asked, [1, 2]);
  await assert.rejects(resolveCallRecordId({ domain: "d", callId: "nope@pbx", fetchPage }), /No call with this Call-ID/);
});
