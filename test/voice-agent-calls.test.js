// Whole calls through the scripts the builder makes, and the check of scripts it didn't make.
import test from "node:test";
import assert from "node:assert/strict";
import { buildAgentScript, readAgentScript, normalizeAgentConfig } from "../voice-agents-v1.js";
import { testAgentCalls, checkAgentScript, playCall } from "../voice-test-v1.js";

const shop = { name: "Shop", greeting: "Hello", greeting_es: "Hola", instructions: "Help", fallback: "100", transfers: [{ name: "Sales", number: "140" }], details: ["name", "phone number"], webhook: "https://example.com/hook" };
const failed = (input) => testAgentCalls(input).filter((row) => !row.ok).map((row) => `${row.name}: ${row.detail}`);

test("every call works, for a full agent, a screened one and the smallest one", () => {
  assert.deepEqual(failed(shop), []);
  assert.deepEqual(failed({ ...shop, transfer_mode: "screened" }), []);
  assert.deepEqual(failed({ greeting: "Hi", instructions: "Help", fallback: "100", end_call: false }), []);
  assert.ok(testAgentCalls({ ...shop, transfer_mode: "screened" }).length > 15);
});
test("an agent without a fallback is reported, because callers are hung up on", () => {
  const rows = failed({ greeting: "Hi", instructions: "Help" });
  assert.equal(rows.length, 4); assert.match(rows[0], /no fallback is set/);
});
test("a caller can't have the PBX dial a number that isn't listed", () => {
  for (const destination of ["9011442079460000", "911", "5551234", "100; 9", ""]) assert.deepEqual(playCall(buildAgentScript(shop).script, { tools: [[4000, "transfer_call", { destination }]] }).transfers, []);
  assert.equal(playCall(buildAgentScript(shop).script, { tools: [[4000, "transfer_call", { destination: "fallback" }]] }).transfers[0].to, "100");
});
test("nothing typed in the builder can become code in the script", () => {
  const evil = "x\ncall.transfer('9011')\u2028call.hangup() */ ${1}";
  const { script } = buildAgentScript({ ...shop, name: evil, company: evil, greeting: evil, greeting_es: evil, instructions: evil, transfers: [{ name: evil.slice(0, 50), number: "140" }], details: [evil.slice(0, 30)] });
  assert.equal(/[\u2028\u2029]/.test(script), false);
  const r = playCall(script, { seconds: 30 }); assert.equal(r.error, null); assert.deepEqual(r.transfers, []); assert.equal(r.hangup, null);
});
test("the new choices are read back for editing, and older settings still build", () => {
  const back = readAgentScript(buildAgentScript({ ...shop, transfer_mode: "screened" }).script).settings;
  assert.equal(back.greetingEs, "Hola"); assert.equal(back.transferMode, "screened");
  assert.deepEqual(normalizeAgentConfig(back), normalizeAgentConfig({ ...shop, transfer_mode: "screened" }));
  const { greetingEs, transferMode, ...old } = back; assert.deepEqual(failed(old), []);
});
test("the webhook gets one report, with how the call ended", () => {
  const { script } = buildAgentScript(shop);
  const r = playCall(script, { tools: [[4000, "save_caller_details", { name: "Ana" }], [12000, "transfer_call", { destination: "Sales" }]] });
  assert.equal(r.http.length, 1); assert.deepEqual([r.http[0].outcome, r.http[0].details, r.http[0].callid], ["transferred to 140", { name: "Ana" }, "test"]);
});
test("the check finds the mistakes seen in real scripts, and none in ours", () => {
  assert.deepEqual(checkAgentScript(buildAgentScript(shop).script), []);
  const found = checkAgentScript("'use strict'\n```\nvar u = 'https://api.openai.com/v1/realtime/calls/x/accept'\nvar m = { model: \"gpt-realtime\", voice: 'onyx' }\nconsole.log(JSON.stringify(args))\ncall.transfer(destination)\nws.send('response.create')\n").map((row) => row.message).join("\n");
  for (const want of [/syntax|Markdown/, /turning off gpt-realtime/, /bad key/, /onyx/, /PBX log/, /any number/, /refused/]) assert.match(found, want);
  assert.deepEqual(checkAgentScript(""), []);
});
