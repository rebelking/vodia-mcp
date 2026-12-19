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
