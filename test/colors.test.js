// The color picker: whatever is picked, letters stay readable and broken saved values do no harm.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const code = readFileSync(new URL("../setup/look.js", import.meta.url), "utf8"), css = readFileSync(new URL("../setup/look.css", import.meta.url), "utf8");
const math = code.slice(code.indexOf('const KEY = "vodia-look"'), code.indexOf("function wheel()"));
const rgb = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));
function load(stored = {}) {
  const kept = { ...stored }, set = {}, root = { style: { setProperty: (name, value) => { set[name] = value; }, removeProperty: (name) => { delete set[name]; } } };
  const made = new Function("read", "save", "root", "theme", "rgb", "colors", "draw", `${math}\nreturn { paletteOf, idea, okLook, wear, tint, BASE, picked: () => picked };`)((key) => kept[key] ?? null, (key, value) => { kept[key] = value; }, root, () => "dark", rgb, () => {}, () => {});
  return { ...made, kept, set };
}
const light = (hex) => { const [r, g, b] = rgb(hex).map((n) => (n /= 255) <= .04045 ? n / 12.92 : ((n + .055) / 1.055) ** 2.4); return .2126 * r + .7152 * g + .0722 * b; };
const contrast = (a, b) => { const [x, y] = [light(a), light(b)].sort((m, n) => n - m); return (x + .05) / (y + .05); };

test("letters and buttons stay readable with any colors, in light and dark", () => {
  const { paletteOf, idea, BASE } = load(), looks = Array.from({ length: 300 }, idea);
  for (let h = 0; h < 360; h += 30) for (const s of [0, 1]) for (const b of [-1, 0, 1]) looks.push({ back: { h, s, b } }, { text: { h, s, b } }, { button: { h, s, b } }, { back: { h, s, b }, text: { h: (h + 180) % 360, s: 1, b: -1 }, button: { h, s, b } });
  for (const look of looks) for (const mode of ["dark", "light"]) {
    const page = Object.fromEntries(Object.entries(BASE[mode]).map(([name, value]) => ["--" + name, value])), now = { ...page, ...paletteOf(look, mode) }, what = `${mode} ${JSON.stringify(look)}`;
    for (const ground of ["--bg", "--card", "--chip"]) {
      if (now["--ink"]) assert.ok(contrast(now["--ink"], now[ground]) >= 7, `letters on ${ground}, ${what}`);
      if (now["--muted"]) assert.ok(contrast(now["--muted"], now[ground]) >= 4.5, `quiet letters on ${ground}, ${what}`);
    }
    if (now["--accent"]) assert.ok(contrast(now["--accent"], now["--accent-ink"]) >= 4.5, `button, ${what}`);
  }
});

test("the colors the math starts from are the ones in the stylesheet", () => {
  const { BASE } = load(), dark = css.slice(css.indexOf(":root{color-scheme:dark"), css.indexOf("@media")), day = css.slice(css.indexOf(":root[data-theme=light]"));
  for (const [name, value] of Object.entries(BASE.dark)) assert.ok(dark.includes(`--${name}:${value};`), `dark ${name}`);
  for (const [name, value] of Object.entries(BASE.light)) assert.ok(day.includes(`--${name}:${value};`), `light ${name}`);
});

test("a wave color picked before is kept, broken values are ignored, and going back clears everything", () => {
  assert.deepEqual(load({ "vodia-color": "275,0.9" }).picked(), { waves: { h: 275, s: .9, b: 0 } });
  assert.deepEqual(load({ "vodia-color": "275,0.9", "vodia-look": "{}" }).picked(), {}, "going back to the Vodia colors is remembered");
  for (const broken of ["", "nonsense", "null", "[]", '"x"', '{"waves":5,"text":{"h":"red","s":1,"b":0}}']) assert.deepEqual(load({ "vodia-look": broken }).picked(), {}, broken);
  assert.deepEqual(load().okLook({ back: { h: 725, s: 9, b: -4 }, other: { h: 1, s: 1, b: 1 } }), { back: { h: 5, s: 1, b: -1 } });
  const one = load();
  one.wear({ button: { h: 120, s: 1, b: 0 } }); assert.ok(one.set["--accent"]); assert.equal(one.set["--wave-1"], undefined, "only what was picked changes");
  one.wear({}); assert.deepEqual(one.set, {}); assert.equal(one.kept["vodia-look"], "{}");
});

test("Connections is first in the menu and first under More, and is listed once", () => {
  const app = readFileSync(new URL("../setup/app.js", import.meta.url), "utf8"), menu = new Function(`${app.match(/^const MENU = .*$/m)[0]} return MENU;`)();
  assert.equal(menu[0][1][0], "connections");
  assert.equal(menu.flatMap(([, items]) => items).filter((id) => id === "connections").length, 1);
  assert.match(app, /more: \(\) => listPage\(id, \[\["", \["connections"\]\], \.\.\.MENU\.slice\(2\)\]\)/);
});

test("on a phone the header stays below the clock and battery", () => {
  const rules = [...css.matchAll(/header:has\(\.color-box\)\{([^}]*padding:[^}]*)\}/g)];
  assert.ok(rules.length);
  for (const [, rule] of rules) assert.match(rule, /safe-area-inset-top/);
});
