import test from "node:test";
import assert from "node:assert/strict";
import { buildOverview } from "../overview-v1.js";

const BAD = "VQSessionReport: CallTerm\r\nLocalMetrics:\r\nPacketLoss:NLR=6.5 JDR=0.0\r\nDelay:RTD=80 ESD=0 IAJ=55\r\nQualityEst:MOSLQ=2.9 MOSCQ=2.9\r\n";
const fake = async (op, { pathParams = {}, queryParams = {} } = {}) => {
  if (op === "get_rest_system_status") return { version: "70.10 (Debian64)", uptime: 313936, fsstat: "36%", current_calls: 2, domains: 2, users: 150 };
  if (op === "get_rest_system_license") return { licensed: true, domains: { max: 1000, actual: 2 } };
  if (op === "get_rest_domain_domain_status_total") return { total: pathParams.domain === "a" ? 100 : 50 };
  if (op === "get_rest_domain_domain_status_registrations") return { registrations: 3 };
  if (op === "get_rest_domain_domain_domain_trunks") return [{ id: "1", name: "Up", type: "register", disabled: "false", status1: "200 OK" }, { id: "2", name: "Down", type: "register", disabled: "", status1: "408 Timeout" }, { id: "3", name: "Off", type: "register", disabled: "true", status1: "" }];
  if (op === "get_rest_domain_domain_cdrs_1") return [{ id: 1 }, { id: 2 }];
  if (op === "get_rest_domain_domain_cdr") return { id: queryParams.id, extensionlegs: [{ extension: "101", quality: BAD }] };
  throw new Error(`unexpected ${op}`);
};

test("the whole-PBX overview has tiles, tenants and what needs attention", async () => {
  const o = await buildOverview({ readPbx: fake, domains: async () => ["a", "b"], trouble: { watching: true, open: [], lastCheck: null } });
  assert.equal(o.scope, "system");
  assert.equal(o.tiles.find((t) => t.label === "PBX version").value, "70.10");
  assert.equal(o.tiles.find((t) => t.label === "Phones registered").value, "6");
  assert.equal(o.tenants.length, 2); assert.equal(o.tenants[0].trunksDown, 1);
  assert.ok(o.attention.some((a) => /trunk not registered|trunks? not registered/i.test(a.text)));
});

test("a tenant overview rates its recent calls and lists open trouble first", async () => {
  const o = await buildOverview({ readPbx: fake, domains: async () => ["a"], domain: "a", trouble: { watching: true, open: [{ domain: "a", kind: "phone", title: "Phone lost registration: extension 101", account: "101" }, { domain: "b", kind: "trunk", title: "x" }] } });
  assert.equal(o.scope, "tenant");
  assert.equal(o.tiles.find((t) => t.label === "Trouble").value, "1");
  assert.match(o.tiles.find((t) => t.label === "Call quality").note, /2 bad/);
  assert.match(o.attention[0].text, /extension 101/);
});
