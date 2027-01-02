// The menu and "Find a setting": every page can be reached, and every search result points at something that exists.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const app = readFileSync(new URL("../setup/app.js", import.meta.url), "utf8"), cut = (from, to) => app.slice(app.indexOf(from), app.indexOf(to, app.indexOf(from)) + to.length);
const { MENU, ACCOUNT, PAGES, FIND, findSettings } = new Function(`${cut("const MENU = ", "\n")}${cut("const ACCOUNT = ", "\n")}${cut("const PAGES = ", "\n};")}${cut("const FIND = ", "\n];")}${cut("function findSettings", "\n}\n")} return { MENU, ACCOUNT, PAGES, FIND, findSettings };`)();
const pages = [...MENU.flatMap(([, items]) => items), ...ACCOUNT], top = (text) => findSettings(text)[0];
test("every page is in the menu once, and every page can be found", () => {
  assert.deepEqual([...pages].sort(), Object.keys(PAGES).filter((id) => !["activity", "more"].includes(id)).sort()); assert.equal(new Set(pages).size, pages.length);
  for (const id of pages.filter((item) => item !== "home")) assert.ok(FIND.some(([, page]) => page === id), `${id} can't be found`);
  for (const [name, items] of MENU) assert.ok(items.length <= 6, `${name} is too long to read at a glance`);
});
test("a search result never points at a text that is gone", () => {
  const code = app.replace(cut("const FIND = ", "\n];"), "");
  for (const [name, page, at] of FIND) { assert.ok(Object.hasOwn(PAGES, page), name); if (at) assert.ok(code.includes(`"${at}"`), `"${name}" jumps to "${at}", which is not on any page`); }
  assert.equal(new Set(FIND.map(([name]) => name)).size, FIND.length);
});
test("people find it by their own words", () => {
  for (const [text, page, name] of [["smtp", "alerts", /Email server/], ["mute", "alerts", /Quiet|Never/], ["healthchecks", "alerts", /Outside check/], ["block ip", "security", /^Block an IP/], ["abuse", "security", /AbuseIPDB/], ["openai", "connections", /OpenAI/], ["ssl", "certificates", /certificate/i], ["invite", "people", /Invite/], ["passkey", "signin", /passkeys/], ["claude", "apps", /Claude/], ["audit", "history", /Who changed/], ["brief", "briefing", /briefing/i], ["delete", "permissions", /deletes/], ["QUIET  time", "alerts", /^Quiet/], ["upgrade", "updates", /Update/], ["cdr", "calls", /Calls/]]) { const hit = top(text); assert.ok(hit, text); assert.equal(hit.page, page, `${text} gave ${hit.name}`); assert.match(hit.name, name); }
  assert.deepEqual(findSettings("  "), []); assert.deepEqual(findSettings("zzz"), []); assert.ok(findSettings("a").length <= 7);
});
