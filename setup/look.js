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

  // One color for the waves, picked on the wheel and kept in this browser: "hue,strength". Light and dark each get
  // their own shades of it. The shades are set by how bright they look, so text stays readable on yellow as on blue.
  const KEY = "vodia-color", SHADES = { dark: [.02, .032, .066, .15], light: [.65, .54, .42, .23] }, STRONG = [.35, .6, .8, .9];
  const hsl = (h, s, l) => [0, 8, 4].map((n) => { const k = (n + h / 30) % 12; return Math.round(255 * (l - s * Math.min(l, 1 - l) * Math.max(-1, Math.min(k - 3, 9 - k, 1)))); });
  const bright = (c) => { const [r, v, b] = c.map((n) => (n /= 255) <= .04045 ? n / 12.92 : ((n + .055) / 1.055) ** 2.4); return .2126 * r + .7152 * v + .0722 * b; };
  const shade = (h, s, goal) => { let low = 0, high = 1; for (let i = 0; i < 14; i++) { const l = (low + high) / 2; if (bright(hsl(h, s, l)) < goal) low = l; else high = l; } return "#" + hsl(h, s, low).map((n) => n.toString(16).padStart(2, "0")).join(""); };
  const parse = (text) => { const m = /^(\d{1,3}),(0(?:\.\d+)?|1)$/.exec(text || ""); return m && +m[1] < 360 ? { h: +m[1], s: +m[2] } : null; };
  let picked = parse(read(KEY));
  function tint() { SHADES[theme()].forEach((goal, i) => (picked ? root.style.setProperty("--wave-" + (i + 1), shade(picked.h, picked.s * STRONG[i], goal)) : root.style.removeProperty("--wave-" + (i + 1)))); }
  function pick(next, blend) {
    picked = next;
    if (next) save(KEY, next.h + "," + next.s); else { try { localStorage.removeItem(KEY); } catch {} }
    tint(); colors(blend); draw();
  }
  const NAMES = ["Red", "Orange", "Yellow", "Lime", "Green", "Mint", "Cyan", "Sky blue", "Blue", "Purple", "Magenta", "Pink"];
  const nameOf = ({ h, s }) => (s < .12 ? "Gray" : NAMES[Math.round(h / 30) % 12]);
  function wheel() {
    const make = (tag, props, ...kids) => { const el = document.createElement(tag); for (const [k, v] of Object.entries(props)) k in el ? el[k] = v : el.setAttribute(k, v); el.append(...kids); return el; };
    const box = make("div", { className: "color-box" });
    const open = make("button", { type: "button", id: "color", "aria-expanded": "false", "aria-controls": "color-panel", "aria-label": "Wave color" }, make("i", { className: "color-dot", "aria-hidden": "true" }), make("span", {}, "Color"));
    const dot = make("i", { className: "wheel-dot", "aria-hidden": "true" });
    const disc = make("div", { className: "wheel", role: "slider", tabIndex: 0, "aria-label": "Wave color. Left and right change the color, up and down how strong it is.", "aria-valuemin": "0", "aria-valuemax": "359" }, dot);
    const name = make("p", { className: "color-name" }), reset = make("button", { type: "button", className: "color-reset" }, "Back to Vodia red");
    const panel = make("div", { id: "color-panel", className: "color-panel", hidden: true, role: "group", "aria-label": "Wave color" }, disc, name, reset);
    const paint = () => {
      const now = picked || { h: 358, s: .8 }, turn = now.h * Math.PI / 180;
      dot.style.left = 50 + 50 * now.s * Math.sin(turn) + "%"; dot.style.top = 50 - 50 * now.s * Math.cos(turn) + "%";
      name.textContent = picked ? nameOf(now) : "Vodia red"; reset.disabled = !picked;
      disc.setAttribute("aria-valuenow", now.h); disc.setAttribute("aria-valuetext", `${name.textContent}, ${Math.round(now.s * 100)}% strong`);
    };
    const set = (h, s, blend) => { pick({ h: (Math.round(h) % 360 + 360) % 360, s: Math.round(Math.max(0, Math.min(1, s)) * 100) / 100 }, blend); paint(); };
    const at = (event) => { const r = disc.getBoundingClientRect(), x = event.clientX - r.left - r.width / 2, y = event.clientY - r.top - r.height / 2; set(Math.atan2(x, -y) * 180 / Math.PI, Math.hypot(x, y) / (r.width / 2)); };
    disc.addEventListener("pointerdown", (event) => { event.preventDefault(); disc.focus({ preventScroll: true }); disc.setPointerCapture(event.pointerId); at(event); });
    disc.addEventListener("pointermove", (event) => { if (disc.hasPointerCapture(event.pointerId)) at(event); });
    disc.addEventListener("keydown", (event) => {
      const [turn, more] = { ArrowRight: [10, 0], ArrowLeft: [-10, 0], ArrowUp: [0, .1], ArrowDown: [0, -.1] }[event.key] || [];
      if (turn === undefined) return;
      event.preventDefault(); const now = picked || { h: 358, s: .8 }; set(now.h + turn, now.s + more);
    });
    reset.addEventListener("click", () => { pick(null, true); paint(); disc.focus({ preventScroll: true }); });
    const show = (yes) => { panel.hidden = !yes; open.setAttribute("aria-expanded", String(yes)); };
    open.addEventListener("click", () => show(panel.hidden));
    document.addEventListener("pointerdown", (event) => { if (!box.contains(event.target)) show(false); });
    box.addEventListener("focusout", (event) => { if (event.relatedTarget && !box.contains(event.relatedTarget)) show(false); });
    box.addEventListener("keydown", (event) => { if (event.key === "Escape" && !panel.hidden) { event.stopPropagation(); show(false); open.focus(); } });
    paint(); box.append(open, panel); return box;
  }

  function button() {
    const el = document.createElement("button"); el.type = "button"; el.id = "theme";
    const sun = '<circle cx="12" cy="12" r="4.5"/><path d="M12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M4.9 4.9l1.8 1.8M17.3 17.3l1.8 1.8M4.9 19.1l1.8-1.8M17.3 6.7l1.8-1.8"/>', moon = '<path d="M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5Z"/>';
    const paint = () => { const light = theme() === "light"; el.innerHTML = `<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${light ? moon : sun}</svg><span>${light ? "Dark" : "Light"}</span>`; el.setAttribute("aria-label", `Switch to ${light ? "dark" : "light"} mode`); };
    el.addEventListener("click", () => { root.dataset.theme = theme() === "light" ? "dark" : "light"; save("vodia-theme", root.dataset.theme); });
    const changed = () => { paint(); tint(); colors(true); draw(); };
    new MutationObserver(changed).observe(root, { attributes: true, attributeFilter: ["data-theme"] }); system.addEventListener("change", changed);
    paint(); return el;
  }
  function start() {
    document.body.prepend(canvas); document.querySelector("header")?.append(button());
    // The wheel is on the setup page. The sign-in page of an AI app only follows the color picked there.
    if (document.getElementById("top")) document.getElementById("theme").before(wheel());
    // Another tab picked a color.
    addEventListener("storage", (event) => { if (event.key === KEY) { picked = parse(event.newValue); tint(); colors(true); draw(); } });
    tint(); colors(); size(); play();
    addEventListener("resize", size); document.addEventListener("visibilitychange", play); still.addEventListener("change", play);
  }
  document.readyState === "loading" ? addEventListener("DOMContentLoaded", start) : start();
})();
