import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { createAlertLog, alertLog, toRecord, resetAlertLog, setAlertDebug, sendTestAlert } from "../alert-log-v1.js";
process.env.VODIA_PUSH_RETRY_MS = "0,0";
const { createPush } = await import("../push-v1.js");

const down = { type: "trouble", id: "phone:a.example:2039|1", domain: "a.example", title: "Phone lost registration: extension 2039" };
const sub = (host = "web.push.apple.com", n = "abc") => ({ endpoint: `https://${host}/${n}`, keys: { p256dh: "B".repeat(87), auth: "a".repeat(22) } });

test("a phone alert that reached every phone is 'sent'; none reached is 'failed'; no phone is 'no_phone'", () => {
  assert.equal(toRecord({ event: down, channel: "phone", result: { devices: 2, sent: 2 } }).outcome, "sent");
  assert.equal(toRecord({ event: down, channel: "phone", result: { devices: 2, sent: 1 } }).outcome, "partly");
  assert.equal(toRecord({ event: down, channel: "phone", result: { devices: 1, sent: 0 } }).outcome, "failed");
  assert.equal(toRecord({ event: down, channel: "phone", result: { devices: 0, why: "no phone" } }).outcome, "no_phone");
  assert.equal(toRecord({ event: down, channel: "email", result: { outcome: "skipped", reason: "email is not set up" } }).outcome, "skipped");
});

test("the log is kept on disk, filtered by extension, and says plainly what failed", () => {
  const file = join(mkdtempSync(join(tmpdir(), "alerts-")), "alert-log.json");
  const log = createAlertLog({ file });
  log.add({ event: down, channel: "phone", result: { devices: 1, sent: 0, failed: 1, attempts: 3, phones: [{ service: "Apple (iPhone)", outcome: "failed", status: 503, error: "Service Unavailable", tries: 3 }] } });
  log.add({ event: { ...down, id: "trunk:a.example:7", title: "Trunk Bulk is down" }, channel: "phone", result: { devices: 1, sent: 1, attempts: 1, phones: [] } });
  const only = alertLog({ match: "2039" });
  assert.equal(only.items.length, 1);
  assert.match(only.items[0].line, /FAILED.*Apple \(iPhone\): HTTP 503 Service Unavailable, 3 tries/);
  assert.match(alertLog({}).summary, /2 alerts.*1 delivered, 1 failed/);
  // Nothing secret on disk: no push address.
  assert.doesNotMatch(readFileSync(file, "utf8"), /push\.apple\.com/);
  resetAlertLog();
  createAlertLog({ file });
  assert.equal(alertLog({}).items.length, 2);
  resetAlertLog();
});

test("a push that fails is tried again, and the result says how many tries", async () => {
  let calls = 0;
  const sender = { sendNotification: async () => { calls++; if (calls < 3) throw Object.assign(new Error("Service Unavailable"), { statusCode: 503 }); } };
  const push = createPush({ db: new DatabaseSync(":memory:"), publicBase: "https://mcp.example", sender });
  push.subscribe("u1", sub());
  let result;
  assert.equal(await push.alert(down, ["u1"], (r) => { result = r; }), 1);
  assert.equal(result.sent, 1);
  assert.equal(result.phones[0].tries, 3);
});

test("a refused push is not retried, a gone phone is removed, and no phone is reported", async () => {
  const sender = { sendNotification: async (to) => { throw Object.assign(new Error(to.endpoint.endsWith("gone") ? "Gone" : "Bad key"), { statusCode: to.endpoint.endsWith("gone") ? 410 : 403 }); } };
  const push = createPush({ db: new DatabaseSync(":memory:"), publicBase: "https://mcp.example", sender });
  push.subscribe("u1", sub("web.push.apple.com", "gone")); push.subscribe("u1", sub("fcm.googleapis.com", "bad"));
  let result;
  await push.alert(down, ["u1"], (r) => { result = r; });
  assert.equal(result.removed, 1); assert.equal(result.failed, 1);
  assert.equal(result.phones.find((p) => p.status === 403).tries, 1);
  assert.equal(push.count("u1"), 0 + 1);
  let none;
  await push.alert(down, ["u2"], (r) => { none = r; });
  assert.equal(none.devices, 0); assert.match(none.why, /no phone/);
  assert.deepEqual(push.devices(["u1"]), [{ admin: "u1", phones: ["Google (Android/Chrome)"] }]);
});

test("a test alert goes through the same delivery and is logged", async () => {
  const sent = [], sender = { sendNotification: async (to, body) => { sent.push(JSON.parse(body)); } };
  const push = createPush({ db: new DatabaseSync(":memory:"), publicBase: "https://mcp.example", sender });
  push.subscribe("u1", sub());
  const log = createAlertLog({ file: join(mkdtempSync(join(tmpdir(), "alerts-")), "a.json") });
  assert.equal((await sendTestAlert("x")).ok, false);
  setAlertDebug({ sendTest: async () => ({ ok: true, results: [log.add({ event: { type: "test", title: "Test alert" }, channel: "phone", result: await push.testAlert(["u1"]), test: true })] }) });
  const out = await sendTestAlert("x");
  assert.equal(out.results[0].outcome, "sent");
  assert.match(sent[0].title, /test alert/i);
  assert.match(alertLog({}).items[0].line, /^Test alert: phone app delivered to 1 phone/);
  resetAlertLog();
});
