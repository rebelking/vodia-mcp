import test from "node:test";
import assert from "node:assert/strict";
import { cleanLog, cleanLogDeep, logLevels, pickLog, readLogRows } from "../pbx-log-v1.js";

const now = Date.now(), at = (ago) => now / 1000 - ago, LOGIN = Buffer.from("mcp:not-a-real-one").toString("base64");
const log = [
  { c: "WEBSERVER", t: at(30), l: 7, m: "HTTP: Request from 10.0.0.1:1", b: `GET /rest/system/domains HTTP/1.1\r\nhost: pbx\r\nAuthorization: Basic ${LOGIN}\r\nCookie: session=abc123\r\n` },
  { c: "SIP", t: at(20), l: 9, d: "one.example.com", m: "Port 83: Resolve 16560: tls 172.65.182.150 5061" },
  { c: "SIP", t: at(19), l: 9, d: "two.example.com", m: "Port 90: Resolve 1: tls 192.0.2.1 5061" },
  { c: "TLS", t: at(18), l: 9, m: "172.65.182.150:5061: Connection refused" },
  { c: "TLS", t: at(18), l: 9, m: "x: Server App Key(66B8949D..81B88282)" },
  { c: "MEDIA", t: at(17), l: 1, m: "Port 82: Audio recv key lU1NCYBgYpj3W98" },
  { c: "SIP", t: at(9000), l: 5, d: "one.example.com", m: "Port 1: old" },
];
test("only the lines that help: this tenant, the PBX's own, recent, no web requests and no keys", () => {
  const out = pickLog(readLogRows(log), { domain: "one.example.com", minutes: 15 });
  assert.deepEqual(out.lines.map((row) => row.text), ["Port 83: Resolve 16560: tls 172.65.182.150 5061", "172.65.182.150:5061: Connection refused"]);
  assert.equal(pickLog(readLogRows(log), { contains: "refused, nothing", minutes: 15 }).lines.length, 1);
  assert.equal(pickLog(readLogRows(log), { kinds: ["tls"], minutes: 15 }).lines.length, 1);
  assert.equal(pickLog(readLogRows(log), { minutes: 15, limit: 1 }).left, 2, "the newest are kept");
});
test("logins never come out, also not when web requests are asked for or the raw read is used", () => {
  for (const out of [JSON.stringify(pickLog(readLogRows(log), { web: true, minutes: 15 })), JSON.stringify(cleanLogDeep(log))]) { assert.ok(!out.includes(LOGIN)); assert.ok(!out.includes("abc123")); assert.match(out, /hidden/); }
  for (const [text, secret] of [['Proxy-Authorization: Digest username="9", response="deadbeef"', "deadbeef"], ['{"sip_password":"hunter2"}', "hunter2"], ["GET /x?token=hunter2&a=1", "hunter2"], ["Bearer sk-hunter2hunter2", "hunter2"], ["a=crypto:1 AES_CM_128 inline:hunter2", "hunter2"]]) assert.ok(!cleanLog(text).includes(secret), text);
});
test("text logs and unknown field names still work", () => {
  assert.equal(readLogRows({ contentType: "text/plain", data: "one\ntwo\n" }).length, 2);
  assert.match(readLogRows([{ odd: "Port 83: x" }])[0].text, /Port 83/);
  assert.deepEqual(readLogRows({}), []);
});
test("a log without kinds, as PBX 70.10 sends it: web requests are still left out", () => {
  const rows = [{ t: now / 1000, l: 8, m: "REST: GET /rest/domain/x/macs" }, { t: now / 1000, l: 9, m: "Request from 192.0.2.1:5 for /prov/a.cfg" }, { t: now / 1000, l: 9, m: "Port 83: Resolve 1: tls 172.65.182.150 5061" }, { t: now / 1000, l: 9, m: "x", zz: "TLS" }];
  assert.deepEqual(pickLog(readLogRows(rows)).lines.map((row) => row.kind), ["", "TLS"]); assert.equal(pickLog(readLogRows(rows), { web: true }).lines.length, 4);
});
test("says when the levels hide connections, or write logins down", () => {
  const out = logLevels({ log_event_sip: "9", log_event_tls: "0", log_event_dns: "0", log_event_trunk: "9", log_event_webserver: "9" });
  assert.deepEqual(out.low, ["tls", "dns"]); assert.equal(out.exposesLogins, true);
});

test("an empty log is explained by the PBX's own time limit, with the way to start it again", async () => {
  const { emptyLogNote } = await import("../pbx-log-v1.js");
  assert.match(emptyLogNote({ log_duration: "3600" }), /time limit \(now 1 hour\)/); assert.match(emptyLogNote({ log_duration: "1800" }), /30 minutes/); assert.match(emptyLogNote({ log_duration: "7200" }), /2 hours/);
  for (const config of [{}, null, { log_duration: "" }, { log_duration: "0" }]) assert.match(emptyLogNote(config), /time limit, even.*plan_sip_trace_logging/);
});

import { oldLogNote } from "../pbx-log-v1.js";
test("a log that stopped long ago says so, instead of asking for more minutes", () => {
  const now = Date.parse("2026-12-28T14:45:00Z"), rows = [{ at: Date.parse("2026-12-24T16:00:00Z") }, { at: null }];
  assert.match(oldLogNote(rows, { log_duration: "3600" }, { minutes: 1440, now }), /newest line .* 2026-12-24 16:00 UTC.*stops logging by itself.*plan_sip_trace_logging/s);
  assert.equal(oldLogNote([{ at: now - 60_000 }], {}, { minutes: 15, now }), ""); assert.equal(oldLogNote([{ at: null }], {}, { minutes: 15, now }), "");
});
