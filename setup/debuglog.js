// A small flight recorder for bug reports: the last things the page did and any errors it hit.
// It keeps only what helps find a bug: page, time, server path and status, error messages.
// It never keeps what people type, request bodies, cookies or anything the server sends back.
window.VodiaDebug = (() => {
  const KEY = "vodia-debug-log", MAX = 150;
  let log = [];
  try { log = JSON.parse(sessionStorage.getItem(KEY) || "[]"); } catch {}
  const keep = () => { try { sessionStorage.setItem(KEY, JSON.stringify(log.slice(-MAX))); } catch {} };
  const cut = (value, max) => String(value ?? "").replace(/[\r\n]+/g, " ").slice(0, max);
  function add(kind, text, extra = {}) {
    log.push({ at: new Date().toISOString(), kind, text: cut(text, 300), page: location.pathname + location.hash.slice(0, 40), ...extra });
    if (log.length > MAX) log = log.slice(-MAX);
    keep();
  }
  addEventListener("error", (event) => add("error", event.message, { where: cut(`${event.filename || ""}:${event.lineno || ""}`, 120) }));
  addEventListener("unhandledrejection", (event) => add("error", event.reason?.message || event.reason));
  const before = console.error.bind(console);
  console.error = (...args) => { add("console", args.map((a) => a?.message || String(a)).join(" ")); before(...args); };
  add("open", "page opened");
  return {
    add,
    // One server call: only the path (no ? part), the answer's status, how long it took and any error text.
    call(method, path, status, ms, error) { add("call", `${method} ${String(path).split("?")[0]}`, { status, ms: Math.round(ms), ...(error ? { error: cut(error, 200) } : {}) }); },
    report() {
      return {
        made: new Date().toISOString(),
        app: /VodiaMCPApp/.test(navigator.userAgent) ? "phone app" : (matchMedia("(display-mode: standalone)").matches || navigator.standalone) ? "home-screen app" : "browser",
        browser: cut(navigator.userAgent, 300), screen: `${screen.width}x${screen.height} @${devicePixelRatio}`, language: navigator.language,
        theme: document.documentElement.dataset.theme || "system", online: navigator.onLine,
        events: log.slice(-MAX),
      };
    },
    clear() { log = []; keep(); },
  };
})();
