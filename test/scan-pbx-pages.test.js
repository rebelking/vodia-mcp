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

test("extractRestPaths finds the lists a page reads after it opens and fillPath refuses unknown placeholders", async () => {
  const { extractRestPaths, fillPath, listChoices } = await import("../scripts/scan-pbx-pages.mjs");
  const paths = extractRestPaths(`<script>fetch("/rest/domain/${"${domain}"}/list_melodies"); fetch('rest/system/dialplans'); x("rest/domain/${"${id}"}/thing")</script>`);
  assert.deepEqual(paths.sort(), ["rest/domain/${domain}/list_melodies", "rest/domain/${id}/thing", "rest/system/dialplans"].sort());
  assert.equal(fillPath("rest/domain/${domain}/list_melodies", "pbx.example.com"), "rest/domain/pbx.example.com/list_melodies");
  assert.equal(fillPath("rest/domain/${id}/thing", "pbx.example.com"), null);
  assert.deepEqual(listChoices({ list: [{ name: "Classic", value: "1" }, { name: "Soft" }] }), [{ value: "1", label: "Classic" }, { value: "Soft", label: "Soft" }]);
});

test("--deep follows links, reads live lists with GET only, and reports pages it could not open", async () => {
  const { createServer } = await import("node:http");
  const { execFile } = await import("node:child_process");
  const { mkdtempSync, readFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const methods = [];
  const pbx = createServer((req, res) => {
    methods.push(req.method);
    const url = new URL(req.url, "http://pbx");
    if (url.pathname === "/tenant/ext.htm") { res.setHeader("content-type", "text/html"); return res.end(`<pbx-select id="euse"><option value="hotel">Hotel</option></pbx-select><a href="more.htm">m</a><a href="secret_page.htm">s</a><script>fetch("rest/domain/\${domain}/list_melodies"); fetch("rest/domain/\${domain}/list_empty"); fetch("rest/domain/\${domain}/api_token")</script>`); }
    if (url.pathname === "/tenant/more.htm") { res.setHeader("content-type", "text/html"); return res.end(`<pbx-select id="found"><option value="x">X</option></pbx-select>`); }
    if (url.pathname === "/tenant/secret_page.htm") { res.statusCode = 302; return res.end(); }
    if (/list_melodies$/.test(url.pathname)) return res.end(JSON.stringify({ list: [{ name: "Classic", value: "1" }] }));
    if (/list_empty$/.test(url.pathname)) return res.end(JSON.stringify({ list: [] }));
    if (/\/ringtones\/en$/.test(url.pathname)) return res.end(JSON.stringify([{ index: 1, value: "external", text: "External Call" }]));
    res.statusCode = 404; res.end();
  });
  await new Promise((done) => pbx.listen(0, "127.0.0.1", done));
  const dir = mkdtempSync(`${tmpdir()}/deep-`);
  await new Promise((done, fail) => execFile(process.execPath, ["scripts/scan-pbx-pages.mjs", "--url", `http://127.0.0.1:${pbx.address().port}`, "--user", "u", "--pages", "tenant/ext.htm", "--deep", "--out", dir], { env: { ...process.env, VODIA_PASS: "p" } }, (error) => error ? fail(error) : done()));
  pbx.close();
  assert.ok(methods.every((m) => m === "GET"), "only GET requests");
  const live = JSON.parse(readFileSync(`${dir}/scan-live-lists.json`, "utf8"));
  const melodies = Object.entries(live.lists).find(([path]) => /list_melodies$/.test(path));
  assert.deepEqual(melodies[1].choices, [{ value: "1", label: "Classic" }]);
  assert.deepEqual(Object.entries(live.lists).find(([path]) => /list_empty$/.test(path))[1].choices, []);
  assert.ok(live.skipped.some((s) => /api_token/.test(s.path)), "secret-looking path is not read");
  const rings = Object.entries(live.lists).find(([path]) => /ringtones\/en$/.test(path));
  assert.ok(rings, "known late lists are read even when the page script hides the address");
  assert.equal(rings[1].choices[0].value, "external");
  const fields = JSON.parse(readFileSync(`${dir}/scan-fields.json`, "utf8"));
  assert.ok(fields.found, "a page found by following a link was scanned");
  const md = readFileSync(`${dir}/scan-report.md`, "utf8");
  assert.match(md, /## Second pass/); assert.match(md, /secret_page\.htm/); assert.match(md, /empty: rest\/domain\/127\.0\.0\.1:\d+\/list_empty/);
});

test("the crawl skips pages that sound like actions", async () => {
  const { SKIP_CRAWL } = await import("../scripts/scan-pbx-pages.mjs");
  for (const p of ["admin/reboot.htm", "admin/snapshot.htm", "admin/setup.htm", "tenant/logout.htm", "admin/swupdate.htm"]) assert.ok(SKIP_CRAWL.test(p), p);
  for (const p of ["tenant/ext2.htm", "admin/moh.htm", "tenant/attendants_list.htm"]) assert.ok(!SKIP_CRAWL.test(p), p);
});
