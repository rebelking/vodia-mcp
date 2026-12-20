// Vodia "PBX at a glance" card (MCP App): a few tiles, what needs attention, and what to ask next.
// Build: node scripts/build-overview-card.mjs
import { App } from "@modelcontextprotocol/ext-apps";

const $ = (id) => document.getElementById(id);
const app = new App({ name: "Vodia PBX at a glance", version: "1.0.0" }, {}, { autoResize: true });
const el = (tag, props = {}, ...kids) => {
  const node = Object.assign(document.createElement(tag), props);
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) node.append(kid);
  return node;
};
const when = (iso) => { try { return new Date(iso).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }); } catch { return iso || ""; } };
function theme(context) { const mode = context?.theme; if (mode === "dark" || mode === "light") document.documentElement.dataset.theme = mode; }
const ask = (text) => { try { app.sendMessage({ role: "user", content: [{ type: "text", text }] }); } catch {} };

function render(o) {
  $("empty").hidden = true; $("card").hidden = false;
  $("headline").textContent = o.scope === "tenant" ? `${o.domain} at a glance` : "Your PBX at a glance";
  $("sub").textContent = [`Read ${when(o.at)}`, o.lastWatchCheck ? `trouble watch checked ${when(o.lastWatchCheck)}` : "trouble watch has not run yet"].join(" \u00b7 ");
  $("tiles").replaceChildren(...o.tiles.map((t) => el("div", { className: `tile ${t.level || ""}` }, el("div", { className: "tl" }, t.label), el("div", { className: "tv" }, t.value), t.note ? el("div", { className: "tn" }, t.note) : null)));
  $("att").replaceChildren(...(o.attention.length ? o.attention.map((a) => el("div", { className: `item ${a.level}` }, a.text, a.detail ? el("div", { className: "d" }, a.detail) : null)) : [el("div", { className: "ok" }, "\u2713 Nothing needs attention right now.")]));
  const rows = o.tenants || [];
  $("tenantsWrap").hidden = !rows.length;
  if (rows.length) $("tenants").replaceChildren(
    el("tr", {}, el("th", {}, "Tenant"), el("th", { className: "n" }, "Accounts"), el("th", { className: "n" }, "Phones"), el("th", { className: "n" }, "Trunks up"), el("th", { className: "n" }, "Not reg.")),
    ...rows.map((t) => el("tr", {}, el("td", {}, t.domain), el("td", { className: "n" }, String(t.accounts ?? "?")), el("td", { className: "n" }, String(t.registered ?? "?")), el("td", { className: "n" }, String(t.trunksUp ?? "?")), el("td", { className: `n ${t.trunksDown ? "w" : ""}` }, String(t.trunksDown ?? "?")))));
  const sugs = [...o.attention.map((a) => a.ask).filter(Boolean), ...o.suggestions].slice(0, 6);
  $("sugs").replaceChildren(...sugs.map((text) => el("button", { className: "sug", onclick: () => ask(text) }, text)));
}

app.ontoolresult = (result) => {
  const sc = result?.structuredContent;
  const o = (sc?.data || sc)?.overview;
  if (o?.tiles) render(o);
  else { $("card").hidden = true; $("empty").hidden = false; $("empty").textContent = result?.isError ? "Could not read the PBX." : "Nothing to show."; }
};
app.onhostcontextchanged = (context) => theme(context);
app.connect().then(() => theme(app.getHostContext())).catch((error) => { $("empty").textContent = `Could not connect to the app: ${error?.message || error}`; });
