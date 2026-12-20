// The app's first screen: pick your Vodia MCP server, then open its setup page inside the app.
// The address is kept on this phone only. Opening the app again goes straight back to it,
// unless the setup page sent us here with ?switch to choose another server.
(() => {
  const form = document.getElementById("connect"), input = document.getElementById("address");
  const problem = document.getElementById("problem"), go = document.getElementById("go");
  const read = () => { try { return JSON.parse(localStorage.getItem("vodia-servers") || "[]"); } catch { return []; } };
  const save = (list) => { try { localStorage.setItem("vodia-servers", JSON.stringify(list.slice(0, 5))); } catch {} };
  const say = (text) => { problem.textContent = text; problem.hidden = !text; };

  // Accepts "mcp.example.com", "https://mcp.example.com/setup" or the link inside the QR code.
  function clean(value) {
    let text = String(value || "").trim();
    if (!text) return null;
    if (!/^https?:\/\//i.test(text)) text = "https://" + text;
    let url;
    try { url = new URL(text); } catch { return null; }
    if (url.protocol !== "https:" || !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(url.hostname)) return null;
    return url.origin;
  }

  async function open(origin) {
    say(""); go.disabled = true; go.textContent = "Checking\u2026";
    try {
      // A Vodia MCP server answers /health; anything else is the wrong address.
      const reply = await fetch(origin + "/health", { cache: "no-store" });
      if (!reply.ok) throw new Error("bad");
    } catch {
      go.disabled = false; go.textContent = "Connect";
      return say("That server didn't answer. Check the address and that this phone is online.");
    }
    save([origin, ...read().filter((item) => item !== origin)]);
    location.href = origin + "/setup";
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const origin = clean(input.value);
    if (!origin) return say("Enter a web address like mcp.example.com. It must use https.");
    open(origin);
  });
  input.addEventListener("input", () => say(""));

  const list = read(), switching = new URLSearchParams(location.search).has("switch");
  if (list.length) {
    document.getElementById("recent").hidden = false;
    document.getElementById("servers").replaceChildren(...list.map((origin) => {
      const item = document.createElement("li"), button = document.createElement("button");
      button.type = "button"; button.className = "server"; button.textContent = origin.replace("https://", "");
      button.addEventListener("click", () => open(origin));
      item.append(button); return item;
    }));
    if (!switching) open(list[0]);
  }
})();
