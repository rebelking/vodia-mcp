import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { createPush } from "../push-v1.js";

const sub = (host = "web.push.apple.com") => ({ endpoint: `https://${host}/abc123`, keys: { p256dh: "B".repeat(87), auth: "a".repeat(22) } });
const make = () => {
  const sent = [], sender = { sendNotification: async (to, body) => { sent.push({ to, body: JSON.parse(body) }); } };
  return { sent, push: createPush({ db: new DatabaseSync(":memory:"), publicBase: "https://mcp.example", sender }) };
};

test("a waiting change buzzes the administrators' phones with a tap to the approval page", async () => {
  const { push, sent } = make();
  assert.match(push.publicKey, /^[A-Za-z0-9_-]{60,}$/);
  push.subscribe("u1", sub()); push.subscribe("u2", sub("fcm.googleapis.com"));
  push.notify("change_approval_requested", { request_id: "EUA693tnuw_Dl3", title: "Create account 700", where: "grandmaple" }, ["u1"]);
  await new Promise((wait) => setTimeout(wait, 50));
  assert.equal(sent.length, 1);
  assert.equal(sent[0].body.url, "https://mcp.example/approve#EUA693tnuw_Dl3");
  assert.match(sent[0].body.body, /Create account 700 on grandmaple/);
  push.notify("change_applied_from_page", { request_id: "EUA693tnuw_Dl3" }, ["u1"]);
  await new Promise((wait) => setTimeout(wait, 50));
  assert.equal(sent.length, 1);
});

test("subscriptions must come from a real phone push service", () => {
  const { push } = make();
  assert.throws(() => push.subscribe("u1", sub("evil.example")), /not supported/);
  assert.throws(() => push.subscribe("u1", { ...sub(), keys: { p256dh: "x", auth: "y" } }), /unreadable/);
  assert.equal(push.count("u1"), 0);
});

test("a watch alert buzzes every administrator's phone, and the all-clear replaces it", async () => {
  const { push, sent } = make();
  push.subscribe("u1", sub()); push.subscribe("u2", sub("fcm.googleapis.com"));
  assert.equal(await push.alert({ type: "trouble", id: "phone:a.example:2039", domain: "a.example", title: "Phone lost registration: 2039", detail: "It was registered before" }, ["u1", "u2"]), 2);
  assert.equal(sent[0].body.title, "Phone lost registration: 2039");
  assert.match(sent[0].body.body, /on a\.example/);
  assert.equal(sent[0].body.url, "https://mcp.example/setup#watch");
  assert.equal(await push.alert({ type: "recovered", id: "phone:a.example:2039", domain: "a.example", title: "Phone registered again: 2039" }, ["u1"]), 1);
  assert.equal(sent[2].body.tag, sent[0].body.tag);
  assert.equal(await push.alert({ type: "trouble", id: "x" }, []), 0);
  assert.equal(await push.alert({ type: "other", id: "x" }, ["u1"]), 0);
});
