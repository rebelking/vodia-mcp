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

  function button() {
    const el = document.createElement("button"); el.type = "button"; el.id = "theme";
    const sun = '<circle cx="12" cy="12" r="4.5"/><path d="M12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M4.9 4.9l1.8 1.8M17.3 17.3l1.8 1.8M4.9 19.1l1.8-1.8M17.3 6.7l1.8-1.8"/>', moon = '<path d="M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5Z"/>';
    const paint = () => { const light = theme() === "light"; el.innerHTML = `<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${light ? moon : sun}</svg><span>${light ? "Dark" : "Light"}</span>`; el.setAttribute("aria-label", `Switch to ${light ? "dark" : "light"} mode`); };
    el.addEventListener("click", () => { root.dataset.theme = theme() === "light" ? "dark" : "light"; save("vodia-theme", root.dataset.theme); });
    const changed = () => { paint(); colors(true); draw(); };
    new MutationObserver(changed).observe(root, { attributes: true, attributeFilter: ["data-theme"] }); system.addEventListener("change", changed);
    paint(); return el;
  }
  function start() {
    document.body.prepend(canvas); document.querySelector("header")?.append(button());
    colors(); size(); play();
    addEventListener("resize", size); document.addEventListener("visibilitychange", play); still.addEventListener("change", play);
  }
  document.readyState === "loading" ? addEventListener("DOMContentLoaded", start) : start();
})();
