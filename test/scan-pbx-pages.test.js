import test from "node:test";
import assert from "node:assert/strict";
import { parsePage } from "../scripts/scan-pbx-pages.mjs";

test("the page scanner reads the PBX's own dropdown tag, plain selects and other fields", () => {
  const html = `<pbx-select id="euse"><option value="">Regular extension</option><option value="hotel" teams="false">Hotel room</option></pbx-select>
    <select name="tz"><option value="CDT">Central</option></select><pbx-select id="melody"></pbx-select>
    <input id="ename" type="text"><input type="hidden" id="skip"><a href="../tenant/acd.htm">q</a>`;
  const p = parsePage(html);
  assert.deepEqual(p.selects.find((s) => s.id === "euse").choices, [{ value: "", label: "Regular extension" }, { value: "hotel", label: "Hotel room" }]);
  assert.equal(p.selects.find((s) => s.id === "tz").choices[0].value, "CDT");
  assert.equal(p.selects.find((s) => s.id === "melody").filledLater, true);
  assert.deepEqual(p.others, [{ id: "ename", type: "text" }]);
  assert.deepEqual(p.links, ["../tenant/acd.htm"]);
});

test("the scanner reads field labels", () => {
  const p = parsePage(`<label for="euse" class="x">Extension feature set</label><pbx-select id="euse"><option value="a">A</option></pbx-select><label for="ename">Name <b>*</b></label><input id="ename">`);
  assert.equal(p.selects[0].label, "Extension feature set");
  assert.equal(p.others[0].label, "Name *");
});

test("the report names what an empty list needs", async () => {
  const { execFileSync } = await import("node:child_process");
  const { mkdtempSync, writeFileSync, readFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const dir = mkdtempSync(`${tmpdir()}/scan-`);
  writeFileSync(`${dir}/p.html`, `<pbx-select id="melody"><option value="">No specific ring melody</option></pbx-select><pbx-select id="euse"><option value="">Regular</option><option value="hotel">Hotel</option></pbx-select>`);
  execFileSync(process.execPath, ["scripts/scan-pbx-pages.mjs", "--file", `${dir}/p.html`, "--out", dir], { stdio: "ignore" });
  const needs = JSON.parse(readFileSync(`${dir}/scan-needs.json`, "utf8"));
  assert.deepEqual(needs.map((n) => n.field), ["melody"]);
  assert.match(needs[0].needs, /ring melody/);
  assert.match(readFileSync(`${dir}/scan-report.md`, "utf8"), /What to create on the PBX/);
});
