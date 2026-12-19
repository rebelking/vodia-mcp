// The tab icon: a ring of growing red dots. It spins while the page loads and while it waits for the server.
window.VodiaSpin = (() => {
  const link = document.getElementById("favicon");
  let busy = 1, frame = 0, timer = null;
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const turn = () => { frame = (frame + 1) % 8; link.href = `/setup-assets/favicon-${frame}.svg`; };
  const rest = () => { clearInterval(timer); timer = null; frame = 0; link.href = "/setup-assets/favicon.svg"; };
  const check = () => { if (busy > 0 && !timer && !still) timer = setInterval(turn, 110); else if (busy <= 0 && timer) rest(); };
  // Load every frame once, so the spin doesn't flicker.
  for (let i = 0; i < 8; i++) new Image().src = `/setup-assets/favicon-${i}.svg`;
  check();
  addEventListener("load", () => setTimeout(() => { busy--; check(); }, 300));
  return { start() { busy++; check(); }, stop() { busy = Math.max(0, busy - 1); check(); } };
})();
