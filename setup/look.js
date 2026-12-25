// Moving background and the dark/light button. Decoration only: nothing here reads PBX data.
(() => {
  const root = document.documentElement;
  const read = (key) => { try { return localStorage.getItem(key); } catch { return null; } };
  const save = (key, value) => { try { localStorage.setItem(key, value); } catch {} };
  const system = matchMedia("(prefers-color-scheme: light)");
  const theme = () => root.dataset.theme || (system.matches ? "light" : "dark");
  if (read("vodia-theme")) root.dataset.theme = read("vodia-theme");

  const still = matchMedia("(prefers-reduced-motion: reduce)");
  const canvas = document.createElement("canvas"), g = canvas.getContext("2d");
  canvas.id = "look"; canvas.setAttribute("aria-hidden", "true");
  let W = 0, H = 0, waves = [], from = [], to = [], tallBy = 1, speedBy = 1, fade = 1;
  const TAU = Math.PI * 2;

  // Layers of sound rolling along the bottom of the page.
  function sound(t) {
    waves.forEach((color, i) => {
      const base = H * (0.5 + i * 0.125), tall = H * (0.1 - i * 0.014) * tallBy, speed = (0.22 + i * 0.09) * speedBy, size = W / (1.35 + i * 0.35);
      g.beginPath(); g.moveTo(0, H);
      for (let x = 0; x <= W + 12; x += 12) { const p = x / size * TAU; g.lineTo(x, base + Math.sin(p + t * speed) * tall * (0.7 + 0.3 * Math.sin(t * 0.3 + i)) + Math.sin(p * 2.3 - t * speed * 1.6 + i) * tall * 0.4); }
      g.lineTo(W, H); g.closePath(); g.globalAlpha = 1; g.fillStyle = color; g.fill();
    });
  }

  let last = 0, clock = 2.6, frame = 0;
  function draw() { if (fade < 1) step(); g.globalAlpha = 1; g.clearRect(0, 0, W, H); sound(clock); if (fade < 1 && (still.matches || document.hidden)) requestAnimationFrame(draw); }
  function tick(now) { frame = requestAnimationFrame(tick); if (now - last < 30) return; clock += Math.min(0.1, (now - last) / 1000); last = now; draw(); }
  function play() { cancelAnimationFrame(frame); draw(); if (!still.matches && !document.hidden) frame = requestAnimationFrame(tick); }
  // Light and dark each have their own waves: colors, height and speed. Switching blends one into the other.
  const rgb = (hex) => { const n = parseInt(hex.replace("#", "").padEnd(6, "0"), 16); return [n >> 16 & 255, n >> 8 & 255, n & 255]; };
  const mix = (a, b, k) => `rgb(${a.map((v, j) => Math.round(v + (b[j] - v) * k)).join(",")})`;
  let fromTall = 1, fromSpeed = 1, goalTall = 1, goalSpeed = 1, fadeStart = 0;
  function colors(blend) {
    const css = getComputedStyle(root), get = (name) => css.getPropertyValue(name).trim();
    const next = [1, 2, 3, 4].map((i) => rgb(get("--wave-" + i) || "#000000"));
    const nTall = parseFloat(get("--wave-tall")) || 1, nSpeed = parseFloat(get("--wave-speed")) || 1;
    if (blend && to.length && !still.matches) { from = waves.length ? waves.map((c) => rgb(c.startsWith("rgb") ? "#" + c.match(/\d+/g).map((v) => (+v).toString(16).padStart(2, "0")).join("") : c)) : to; fromTall = tallBy; fromSpeed = speedBy; fadeStart = performance.now(); fade = 0; }
    else { from = next; fromTall = nTall; fromSpeed = nSpeed; fade = 1; }
    to = next; goalTall = nTall; goalSpeed = nSpeed; step();
  }
  function step() {
    if (fade < 1) fade = Math.min(1, (performance.now() - fadeStart) / 900);
    const k = fade * fade * (3 - 2 * fade);
    waves = to.map((c, i) => mix(from[i] || c, c, k)); tallBy = fromTall + (goalTall - fromTall) * k; speedBy = fromSpeed + (goalSpeed - fromSpeed) * k;
  }
  function size() { const ratio = Math.min(devicePixelRatio || 1, 1.5); W = innerWidth; H = innerHeight; canvas.width = W * ratio; canvas.height = H * ratio; g.setTransform(ratio, 0, 0, ratio, 0, 0); draw(); }

  // Colors picked on the wheel, kept in this browser. Each part has a hue, a strength and a brightness ("b", -1 to 1).
  // Light and dark each work out their own shades from that, and letters are always set light or dark enough to read.
  const KEY = "vodia-look", SAVED = "vodia-looks", OLD = "vodia-color";
  const PARTS = [["waves", "Waves", { h: 358, s: .8, b: 0 }], ["back", "Background", { h: 217, s: .3, b: 0 }], ["text", "Letters", { h: 215, s: .3, b: -.5 }], ["button", "Buttons", { h: 358, s: .79, b: 0 }]];
  const SHADES = { dark: [.02, .032, .066, .15], light: [.65, .54, .42, .23] }, STRONG = [.35, .6, .8, .9];
  const BACK = { dark: { bg: .0055, card: .0125, chip: .031, line: .04, edge: .12 }, light: { bg: .65, card: .75, chip: .6, line: .5, edge: .21 } };
  const hsl = (h, s, l) => [0, 8, 4].map((n) => { const k = (n + h / 30) % 12; return Math.round(255 * (l - s * Math.min(l, 1 - l) * Math.max(-1, Math.min(k - 3, 9 - k, 1)))); });
  const bright = (c) => { const [r, v, b] = c.map((n) => (n /= 255) <= .04045 ? n / 12.92 : ((n + .055) / 1.055) ** 2.4); return .2126 * r + .7152 * v + .0722 * b; };
  const hex = (c) => "#" + c.map((n) => n.toString(16).padStart(2, "0")).join("");
  // The shade of a color that looks as bright as "goal". "over" picks the first one that is at least that bright.
  const shade = (h, s, goal, over) => { let low = 0, high = 1; for (let i = 0; i < 16; i++) { const l = (low + high) / 2; if (bright(hsl(h, s, l)) < goal) low = l; else high = l; } return hex(hsl(h, s, over ? high : low)); };
  const between = (n, a, b) => Math.max(a, Math.min(b, n)), readJson = (key) => { try { return JSON.parse(read(key)); } catch { return null; } };
  const okPart = (p) => p && [p.h, p.s, p.b].every(Number.isFinite) ? { h: ((p.h % 360) + 360) % 360, s: between(p.s, 0, 1), b: between(p.b, -1, 1) } : null;
  const okLook = (look) => Object.fromEntries(PARTS.map(([id]) => [id, okPart(look?.[id])]).filter(([, p]) => p));
  let picked = okLook(readJson(KEY));
  if (!read(KEY)) { const m = /^(\d{1,3}),(0(?:\.\d+)?|1)$/.exec(read(OLD) || ""); if (m) picked = okLook({ waves: { h: +m[1], s: +m[2], b: 0 } }); }
  // Buttons use the whole range, so a brand's own color comes out as it is.
  const buttonGoal = (b) => .02 + .78 * ((b + 1) / 2) ** 2;
  function paletteOf(look, mode) {
    const dark = mode === "dark", out = {};
    if (look.waves) SHADES[mode].forEach((goal, i) => out["--wave-" + (i + 1)] = shade(look.waves.h, look.waves.s * STRONG[i], between(goal * (1 + look.waves.b * (dark ? .6 : .3)), 0, .9)));
    if (look.back) for (const [name, goal] of Object.entries(BACK[mode])) out["--" + name] = shade(look.back.h, look.back.s * (name === "edge" ? .5 : 1), goal * (dark ? 2 ** look.back.b : 1 + look.back.b * .12));
    if (look.text || look.back) {
      // Measured against the hardest surface letters sit on: 7 to 1 for text, 4.5 to 1 for the quieter text.
      const { h, s, b } = look.text || { h: 215, s: .3, b: .6 }, grounds = Object.keys(BACK[mode]).slice(0, 3).map((name) => bright(rgb(out["--" + name] || BASE[mode][name]))), worst = dark ? Math.max(...grounds) : Math.min(...grounds), more = (b + 1) / 2;
      const need = (ratio) => (dark ? (worst + .05) * ratio * 1.02 - .05 : (worst + .05) / (ratio * 1.02) - .05), ink = need(7), soft = need(4.6);
      out["--ink"] = shade(h, s, dark ? ink + (.97 - ink) * more : ink * (1 - more), dark); out["--muted"] = shade(h, s * .7, dark ? soft + (ink - soft) * more * .8 : soft + (ink - soft) * more * .8, dark);
    }
    if (look.button) { const c = shade(look.button.h, look.button.s, buttonGoal(look.button.b)), l = bright(rgb(c)); out["--accent"] = c; out["--accent-ink"] = 1.05 / (l + .05) >= (l + .05) / .05 ? "#ffffff" : "#000000"; }
    return out;
  }
  const BASE = { dark: { bg: "#0c1119", card: "#161e2b", chip: "#263246" }, light: { bg: "#d8d5cf", card: "#e5e2dc", chip: "#cdc9c1" } };
  const NAMED = ["--wave-1", "--wave-2", "--wave-3", "--wave-4", "--bg", "--card", "--chip", "--line", "--edge", "--ink", "--muted", "--accent", "--accent-ink"];
  function tint() { const now = paletteOf(picked, theme()); for (const name of NAMED) now[name] ? root.style.setProperty(name, now[name]) : root.style.removeProperty(name); }
  function wear(next, blend) { picked = okLook(next); save(KEY, JSON.stringify(picked)); tint(); colors(blend); draw(); }
  const NAMES = ["Red", "Orange", "Yellow", "Lime", "Green", "Mint", "Cyan", "Sky blue", "Blue", "Purple", "Magenta", "Pink"];
  const nameOf = ({ h, s }) => (s < .12 ? "Gray" : NAMES[Math.round(h / 30) % 12]);
  // A new scheme every time: one color, and others that sit well with it on the wheel.
  function idea() {
    const any = (a, b) => a + Math.random() * (b - a), h = any(0, 360), [second, third] = [[0, 0], [30, -30], [180, 0], [120, 240], [150, 210], [60, 180]][Math.floor(Math.random() * 6)];
    return okLook({ waves: { h, s: any(.5, 1), b: any(-.5, .6) }, back: { h: h + second, s: any(.1, .7), b: any(-.8, .8) }, text: { h: h + third, s: any(.3, 1), b: any(-.9, .5) }, button: { h: h + (third || second), s: any(.6, 1), b: any(-.4, .5) } });
  }
  let repaint = () => {};
  function wheel() {
    const make = (tag, props, ...kids) => { const el = document.createElement(tag); for (const [k, v] of Object.entries(props)) k in el ? el[k] = v : el.setAttribute(k, v); el.append(...kids); return el; };
    let part = "waves", ideas = Array.from({ length: 6 }, idea), looks = (Array.isArray(readJson(SAVED)) ? readJson(SAVED) : []).map(okLook).slice(0, 12);
    const box = make("div", { className: "color-box" });
    const open = make("button", { type: "button", id: "color", "aria-expanded": "false", "aria-controls": "color-panel", "aria-label": "Colors" }, make("i", { className: "color-dot", "aria-hidden": "true" }), make("span", {}, "Color"));
    const dot = make("i", { className: "wheel-dot", "aria-hidden": "true" });
    const disc = make("div", { className: "wheel", role: "slider", tabIndex: 0, "aria-valuemin": "0", "aria-valuemax": "359" }, dot);
    const tabs = PARTS.map(([id, label]) => make("button", { type: "button", onclick: () => { part = id; paint(); } }, make("i", { className: "part-dot part-" + id, "aria-hidden": "true" }), label));
    const slide = make("input", { type: "range", min: -100, max: 100, id: "color-bright" }), code = make("input", { type: "text", id: "color-code", maxLength: 7, placeholder: "#1a73e8", autocomplete: "off", spellcheck: false });
    const name = make("p", { className: "color-name" }), hint = make("p", { className: "color-hint", role: "status" }), ideaRow = make("div", { className: "looks" }), savedRow = make("div", { className: "looks" }), savedBox = make("div", {}, make("p", { className: "color-label" }, "Your schemes"), savedRow);
    const again = make("button", { type: "button", className: "color-reset", onclick: () => { ideas = Array.from({ length: 6 }, idea); paint(); } }, "Show 6 more"), keep = make("button", { type: "button", className: "color-reset", onclick: () => { looks = [picked, ...looks].slice(0, 12); save(SAVED, JSON.stringify(looks)); paint(); } }, "Save this scheme"), reset = make("button", { type: "button", className: "color-reset", onclick: () => { wear({}, true); paint(); disc.focus({ preventScroll: true }); } }, "Back to Vodia colors");
    const panel = make("div", { id: "color-panel", className: "color-panel", hidden: true, role: "group", "aria-label": "Colors" }, make("div", { className: "parts", role: "group", "aria-label": "What to color" }, ...tabs), disc, name,
      make("div", { className: "color-field" }, make("label", { htmlFor: "color-bright" }, "Brightness"), slide), make("div", { className: "color-field" }, make("label", { htmlFor: "color-code" }, "Color code"), code), hint,
      make("p", { className: "color-label" }, "Ready-made schemes"), ideaRow, again, savedBox, make("div", { className: "color-end" }, keep, reset));
    const base = () => PARTS.find(([id]) => id === part)[2], now = () => picked[part] || base();
    const look = (one, words, extra) => { const p = paletteOf(one, theme()), el = make("button", { type: "button", className: "look", "aria-label": words, title: words, onclick: () => { wear(one, true); paint(); } }, "Aa", make("i", {}), make("i", {})); el.style.background = p["--card"] || "var(--card)"; el.style.color = p["--ink"] || "var(--ink)"; el.children[0].style.background = p["--wave-4"] || "#d71920"; el.children[1].style.background = p["--accent"] || "#d71920"; return extra ? make("span", { className: "kept" }, el, extra) : el; };
    const wordsOf = (one) => [...new Set(PARTS.filter(([id]) => one[id]).map(([id]) => nameOf(one[id])))].join(", ") || "Vodia colors";
    const paint = () => {
      const at = now(), turn = at.h * Math.PI / 180;
      tabs.forEach((tab, i) => tab.setAttribute("aria-pressed", String(PARTS[i][0] === part)));
      dot.style.left = 50 + 50 * at.s * Math.sin(turn) + "%"; dot.style.top = 50 - 50 * at.s * Math.cos(turn) + "%";
      name.textContent = picked[part] ? nameOf(at) : "Vodia color"; slide.value = Math.round(at.b * 100); reset.disabled = !Object.keys(picked).length; keep.disabled = !Object.keys(picked).length || JSON.stringify(looks[0]) === JSON.stringify(picked);
      hint.textContent = part === "text" ? "Letters are kept light or dark enough to read." : "";
      disc.setAttribute("aria-label", `${PARTS.find(([id]) => id === part)[1]}. Left and right change the color, up and down how strong it is.`); disc.setAttribute("aria-valuenow", Math.round(at.h)); disc.setAttribute("aria-valuetext", `${name.textContent}, ${Math.round(at.s * 100)}% strong`);
      if (document.activeElement !== code) code.value = "";
      ideaRow.replaceChildren(...ideas.map((one) => look(one, wordsOf(one)))); savedBox.hidden = !looks.length;
      savedRow.replaceChildren(...looks.map((one, i) => look(one, "Your scheme: " + wordsOf(one), make("button", { type: "button", className: "look-off", "aria-label": `Remove your scheme ${wordsOf(one)}`, onclick: () => { looks.splice(i, 1); save(SAVED, JSON.stringify(looks)); paint(); keep.focus(); } }, "\u00d7"))));
    };
    const set = (change) => { wear({ ...picked, [part]: { ...now(), ...change } }); paint(); };
    const at = (event) => { const r = disc.getBoundingClientRect(), x = event.clientX - r.left - r.width / 2, y = event.clientY - r.top - r.height / 2; set({ h: Math.atan2(x, -y) * 180 / Math.PI, s: Math.hypot(x, y) / (r.width / 2) }); };
    disc.addEventListener("pointerdown", (event) => { event.preventDefault(); disc.focus({ preventScroll: true }); disc.setPointerCapture(event.pointerId); at(event); });
    disc.addEventListener("pointermove", (event) => { if (disc.hasPointerCapture(event.pointerId)) at(event); });
    disc.addEventListener("keydown", (event) => {
      const [turn, more] = { ArrowRight: [5, 0], ArrowLeft: [-5, 0], ArrowUp: [0, .05], ArrowDown: [0, -.05] }[event.key] || [];
      if (turn === undefined) return;
      event.preventDefault(); set({ h: now().h + turn, s: now().s + more });
    });
    slide.addEventListener("input", () => set({ b: slide.value / 100 }));
    code.addEventListener("input", () => {
      const m = /^#?([0-9a-f]{6}|[0-9a-f]{3})$/i.exec(code.value.trim());
      if (!m) return;
      const c = rgb("#" + (m[1].length === 3 ? m[1].replace(/./g, "$&$&") : m[1])), [r, v, b] = c.map((n) => n / 255), top = Math.max(r, v, b), low = Math.min(r, v, b), gap = top - low, l = (top + low) / 2;
      const h = !gap ? 0 : 60 * (top === r ? ((v - b) / gap + 6) % 6 : top === v ? (b - r) / gap + 2 : (r - v) / gap + 4), s = gap ? gap / (1 - Math.abs(2 * l - 1)) : 0;
      set({ h, s, ...(part === "button" ? { b: Math.sqrt(between((bright(c) - .02) / .78, 0, 1)) * 2 - 1 } : {}) });
      hint.textContent = part === "button" ? "" : "The shade is adjusted for day and night.";
    });
    const show = (yes) => { panel.hidden = !yes; open.setAttribute("aria-expanded", String(yes)); if (yes) paint(); };
    open.addEventListener("click", () => show(panel.hidden));
    document.addEventListener("pointerdown", (event) => { if (!box.contains(event.target) && !event.target.closest?.("#theme")) show(false); });
    box.addEventListener("focusout", (event) => { if (event.relatedTarget && !box.contains(event.relatedTarget) && event.relatedTarget.id !== "theme") show(false); });
    box.addEventListener("keydown", (event) => { if (event.key === "Escape" && !panel.hidden) { event.stopPropagation(); show(false); open.focus(); } });
    repaint = () => { if (!panel.hidden) paint(); };
    paint(); box.append(open, panel); return box;
  }

  function button() {
    const el = document.createElement("button"); el.type = "button"; el.id = "theme";
    const sun = '<circle cx="12" cy="12" r="4.5"/><path d="M12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M4.9 4.9l1.8 1.8M17.3 17.3l1.8 1.8M4.9 19.1l1.8-1.8M17.3 6.7l1.8-1.8"/>', moon = '<path d="M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5Z"/>';
    const paint = () => { const light = theme() === "light"; el.innerHTML = `<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${light ? moon : sun}</svg><span>${light ? "Dark" : "Light"}</span>`; el.setAttribute("aria-label", `Switch to ${light ? "dark" : "light"} mode`); };
    el.addEventListener("click", () => { root.dataset.theme = theme() === "light" ? "dark" : "light"; save("vodia-theme", root.dataset.theme); });
    const changed = () => { paint(); tint(); colors(true); draw(); repaint(); };
    new MutationObserver(changed).observe(root, { attributes: true, attributeFilter: ["data-theme"] }); system.addEventListener("change", changed);
    paint(); return el;
  }
  function start() {
    document.body.prepend(canvas); document.querySelector("header")?.append(button());
    // The wheel is on the setup page. The sign-in page of an AI app only follows the colors picked there.
    if (document.getElementById("top")) document.getElementById("theme").before(wheel());
    // Another tab picked other colors.
    addEventListener("storage", (event) => { if (event.key === KEY) { picked = okLook(readJson(KEY)); tint(); colors(true); draw(); repaint(); } });
    tint(); colors(); size(); play();
    addEventListener("resize", size); document.addEventListener("visibilitychange", play); still.addEventListener("change", play);
  }
  document.readyState === "loading" ? addEventListener("DOMContentLoaded", start) : start();
})();
