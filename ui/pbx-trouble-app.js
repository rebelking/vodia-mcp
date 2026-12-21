// Vodia PBX trouble card (MCP App). Shows what the server's own PBX check found: trunks down and phones
// that lost their registration, or that all is well. Build: node scripts/build-trouble-card.mjs
import { App } from "@modelcontextprotocol/ext-apps";

const $ = (id) => document.getElementById(id);
const app = new App({ name: "Vodia PBX Trouble", version: "1.0.0" }, {}, { autoResize: true });
const el = (tag, props = {}, ...kids) => {
  const node = Object.assign(document.createElement(tag), props);
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) node.append(kid);
  return node;
};
const when = (iso) => { try { return new Date(iso).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }); } catch { return iso || ""; } };
const LABEL = { trunk: "Trunk", phone: "Phone", phones: "Phones", quality: "Call quality" };

function theme(context) {
  const mode = context?.theme;
  if (mode === "dark" || mode === "light") document.documentElement.dataset.theme = mode;
}

function render(t) {
  $("empty").hidden = true; $("card").hidden = false;
  const open = t.open || [];
  $("card").className = `card ${open.length ? "bad" : "ok"}`;
  $("icon").textContent = open.length ? "!" : "\u2713";
  $("headline").textContent = open.length ? `${open.length} problem${open.length === 1 ? "" : "s"} on the PBX` : t.watching ? "No trouble found" : "The trouble watch is not running";
  $("sub").textContent = t.lastCheck ? `Last check ${when(t.lastCheck)}` : "No check has run yet";
  if (t.lastDay?.summary) $("sub").textContent += ` \u00b7 ${t.lastDay.summary}`;
  const recentBack = (t.recent || []).filter((e) => e.type === "recovered").slice(0, 3);
  const rows = [
    ...open.map((issue) => el("div", { className: "row badrow" },
      el("div", { className: "label" }, issue.title),
      el("span", { className: "chip bad" }, LABEL[issue.kind] || "Trouble"),
      el("div", { className: "what" }, issue.detail || ""),
      el("div", { className: "when" }, `${issue.domain} \u00b7 since ${when(issue.since)}`))),
    ...recentBack.map((e) => el("div", { className: "row" },
      el("div", { className: "label" }, e.title),
      el("span", { className: "chip ok" }, "\u2713 Back"),
      el("div", { className: "what" }, String(e.detail || "").split(". ")[0]),
      el("div", { className: "when" }, `${e.domain} \u00b7 ${when(e.at)}`))),
  ];
  $("rows").hidden = rows.length === 0;
  $("rows").replaceChildren(...rows);
  $("ask").textContent = open.length ? "Ask me to troubleshoot any of these, for example: \u201cwhy is that trunk down?\u201d" : t.lastError ? `The last check could not finish: ${t.lastError}` : "";
}

app.ontoolresult = (result) => {
  const sc = result?.structuredContent;
  const t = (sc?.data || sc)?.trouble;
  if (t) render(t);
  else { $("card").hidden = true; $("empty").hidden = false; $("empty").textContent = result?.isError ? "Could not read the trouble watch." : "Nothing to show."; }
};
app.onhostcontextchanged = (context) => theme(context);
app.connect().then(() => theme(app.getHostContext())).catch((error) => { $("empty").textContent = `Could not connect to the app: ${error?.message || error}`; });
