import test from "node:test";
import assert from "node:assert/strict";
import { readTenant, compare, settle } from "../watch-v1.js";

const trunk = (id, status, extra = {}) => ({ id, name: `T${id}`, type: "register", disabled: "false", status1: status, ...extra });
const phone = (user, mac) => ({ user, username: mac, ua: "Yealink T58W", adr: "udp:1.2.3.4:5060" });

test("a trunk is reported only after two bad looks, and recovery is reported", () => {
  const memory = new Map(), open = new Map();
  const look = (status) => compare(memory, "a.example", readTenant([trunk("1", status), trunk("2", "", { disabled: "true" }), trunk("3", "", { type: "gateway" })], []));
  assert.deepEqual(settle(open, look("200 OK")), []);        // first look learns
  assert.deepEqual(settle(open, look("408 Timeout")), []);   // one bad look is not enough
  const down = settle(open, look("408 Timeout"));
  assert.equal(down.length, 1); assert.equal(down[0].type, "trouble"); assert.match(down[0].title, /Trunk T1 is down/);
  assert.deepEqual(settle(open, look("408 Timeout")), []);   // still down: no second alert
  const back = settle(open, look("200 OK"));
  assert.equal(back[0].type, "recovered"); assert.match(back[0].title, /T1 is back/);
});

test("a phone that stays unregistered is reported; three or more become one alert; push tokens are ignored", () => {
  const memory = new Map(), open = new Map();
  const all = [phone("101", "A"), phone("102", "B"), phone("103", "C"), phone("104", "D"), { user: "105", event: "wakeup", ua: "VodiaPhone" }];
  const look = (rows) => settle(open, compare(memory, "a.example", readTenant([], rows)));
  look(all);
  assert.deepEqual(look(all.filter((r) => r.user !== "101")), []);
  const one = look(all.filter((r) => r.user !== "101"));
  assert.equal(one.length, 1); assert.match(one[0].title, /extension 101/);
  assert.equal(look(all)[0].type, "recovered");
  look([phone("104", "D")]);
  const many = look([phone("104", "D")]);
  assert.equal(many.length, 1); assert.match(many[0].title, /3 phones lost registration/);
});

import { parseQuality, rateLeg, rateCall } from "../quality-v1.js";
import { compareQuality } from "../watch-v1.js";

const GOOD = "VQSessionReport: CallTerm\r\nLocalMetrics:\r\nPacketLoss:NLR=0.0 JDR=0.0\r\nDelay:RTD=0 ESD=0 IAJ=16\r\nQualityEst:MOSLQ=4.2 MOSCQ=4.2\r\nRemoteMetrics:\r\nPacketLoss:NLR=0.0 JDR=0.4\r\nDelay:RTD=12 ESD=136 IAJ=2\r\nQualityEst:MOSLQ=4.4 MOSCQ=4.4\r\n";
const BAD = "VQSessionReport: CallTerm\r\nLocalMetrics:\r\nPacketLoss:NLR=6.5 JDR=0.0\r\nDelay:RTD=80 ESD=0 IAJ=55\r\nQualityEst:MOSLQ=2.9 MOSCQ=2.9\r\n";

test("call quality reports are read and rated", () => {
  const q = parseQuality(GOOD);
  assert.equal(q.local.mos, 4.2); assert.equal(q.remote.rttMs, 12);
  assert.equal(rateLeg(q).bad, false);
  const bad = rateLeg(parseQuality(BAD));
  assert.equal(bad.bad, true);
  assert.deepEqual(bad.why, ["MOS 2.9", "6.5% packet loss", "55 ms jitter"]);
  assert.equal(parseQuality("nothing here"), null);
  const call = rateCall({ id: 9, from: "<sip:2002@x>", to: "<sip:2039@x>", start: "1797456995.5", extensionlegs: [{ extension: "2002", quality: GOOD }, { extension: "2039", quality: BAD }], trunklegs: [] });
  assert.equal(call.bad, true); assert.equal(call.worstMos, 2.9); assert.equal(call.legs[1].target, "extension 2039");
});

test("two bad calls on the same extension within an hour become a quality problem", () => {
  const memory = new Map();
  const call = (ext, q) => rateCall({ id: 1, extensionlegs: [{ extension: ext, quality: q }] });
  assert.deepEqual(compareQuality(memory, "a", [], 10, 0), []);              // first look: start point only
  assert.deepEqual(compareQuality(memory, "a", [call("2039", BAD)], 11, 1000), []);
  const found = compareQuality(memory, "a", [call("2039", BAD), call("2002", GOOD)], 12, 2000);
  assert.equal(found.length, 1); assert.match(found[0].title, /Poor call quality on extension 2039/);
  assert.deepEqual(compareQuality(memory, "a", [], 12, 2000 + 61 * 60 * 1000), []); // an hour later it clears
});
