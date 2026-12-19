import test from "node:test";
import assert from "node:assert/strict";
import { scannedChoices } from "../admin.js";

test("scanned choices hold real lists and no page chrome", () => {
  const pages = scannedChoices.pages;
  assert.ok(Object.keys(pages).length > 20);
  const all = Object.values(pages).flatMap((p) => Object.keys(p.fields));
  assert.ok(all.includes("type"));
  assert.ok(!all.some((f) => /^(translation|ai-chat|lookup-page-size|page-size)/.test(f)));
  for (const p of Object.values(pages)) for (const list of Object.values(p.fields)) for (const [value, label] of list) assert.equal(typeof value + typeof label, "stringstring");
});
