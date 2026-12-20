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
