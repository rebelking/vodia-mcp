// Regression test: apply_account_batch must send its writes as real POSTs,
// not through the read-only GET helper ("Unknown Vodia read operation.").
import test from "node:test";
import assert from "node:assert/strict";

process.env.VODIA_URL = "https://pbx.test.invalid";
process.env.VODIA_USER = "admin";
process.env.VODIA_PASS = "secret";
process.env.VODIA_ADMIN_PROFILE = "full";

const { registerAdminTools } = await import("../admin.js");

function harness() {
  const tools = new Map();
  const server = { registerTool: (name, _def, handler) => tools.set(name, handler) };
  const requests = [];
  globalThis.fetch = async (url, init = {}) => {
    requests.push({ url: String(url), method: init.method || "GET", body: init.body ? JSON.parse(init.body) : undefined });
    return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
  };
  const readOnly = async (operationId) => { throw new Error(`read-only helper must not be used for writes (${operationId})`); };
  registerAdminTools(server, {
    audit: () => {},
    success: (data, meta, message) => ({ ok: true, data, meta, message }),
    failure: (error) => ({ ok: false, error: String(error?.message || error) }),
    redactSensitive: (v) => v,
    callOperation: readOnly,
    actor: "tester",
  });
  return { tools, requests };
}

test("account batch create + update is written to the PBX", async () => {
  const { tools, requests } = harness();
  const plan = await tools.get("plan_account_batch")({
    domain: "vodiatech.example.com",
    operations: [
      { action: "create", type: "extensions", accounts: "7000" },
      { action: "update", account: "7000", changes: { first_name: "Salem", display_name: "New Hampshire" } },
    ],
    reason: "regression test",
  });
  assert.equal(plan.ok, true, plan.error);
  const applied = await tools.get("apply_account_batch")({ change_id: plan.data.changeId, confirmation: plan.data.requiredConfirmation });
  assert.equal(applied.ok, true, applied.error);
  assert.equal(applied.data.succeeded, 2, JSON.stringify(applied.data.results));
  assert.equal(applied.data.complete, true);
  const writes = requests.filter((r) => r.method === "POST");
  assert.equal(writes.length, 2);
  assert.match(writes[0].url, /\/rest\/domain\/vodiatech\.example\.com\/addacc$/);
  assert.deepEqual(writes[0].body, { type: "extensions", account_ext: "7000" });
  assert.deepEqual(writes[1].body, { first_name: "Salem", display_name: "New Hampshire" });
});

test("account batch refuses hidden [REDACTED] values at plan time", async () => {
  const { tools } = harness();
  const plan = await tools.get("plan_account_batch")({
    domain: "vodiatech.example.com",
    operations: [{ action: "update", account: "7000", changes: { password: "[REDACTED]" } }],
    reason: "regression test",
  });
  assert.equal(plan.ok, false);
  assert.match(plan.error, /hidden value/);
});
