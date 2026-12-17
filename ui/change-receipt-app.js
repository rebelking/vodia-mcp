// Vodia change confirmation card (MCP App). Shows what an apply tool changed, as the PBX reports it afterwards.
// Build: node scripts/build-receipt-card.mjs
import { App } from "@modelcontextprotocol/ext-apps";

const $ = (id) => document.getElementById(id);
const app = new App({ name: "Vodia Change Confirmation", version: "1.0.0" }, {}, { autoResize: true });
const el = (tag, props = {}, ...kids) => {
  const node = Object.assign(document.createElement(tag), props);
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) node.append(kid);
  return node;
};
const show = (value) => value === null || value === undefined || value === "" ? "(empty)" : typeof value === "object" ? JSON.stringify(value) : String(value);
const when = (iso) => { try { return new Date(iso).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }); } catch { return iso || ""; } };
const WORDS = { ok: "\u2713 Kept", bad: "\u2717 Not kept", unchecked: "Not checked", skipped: "Skipped" };

function theme(context) {
  const mode = context?.theme;
  if (mode === "dark" || mode === "light") document.documentElement.dataset.theme = mode;
}

function render(receipt) {
  $("empty").hidden = true; $("card").hidden = false;
  const kind = receipt.outcome === "done" ? "" : receipt.outcome === "failed" || receipt.outcome === "partial" ? "bad" : "warn";
  $("card").className = `card ${kind}`;
  $("icon").textContent = kind === "bad" ? "\u2717" : kind === "warn" ? "!" : "\u2713";
  $("headline").textContent = receipt.headline;
  $("sub").textContent = [receipt.title, receipt.tenant, when(receipt.at)].filter(Boolean).join(" \u00b7 ");
  $("rows").replaceChildren(...receipt.rows.map((row) => el("div", { className: `row${row.status === "bad" ? " badrow" : ""}` },
    el("div", { className: "label" }, row.label),
    el("span", { className: `chip ${row.status}` }, WORDS[row.status] || row.status),
    row.before !== undefined || row.after !== undefined ? el("div", { className: "change" }, el("span", { className: "from" }, show(row.before)), el("span", { className: "arrow" }, "\u2192"), el("strong", {}, show(row.after))) : null,
    row.note ? el("div", { className: "note" }, row.note) : null)));
  const a = receipt.approval, foot = [];
  if (a) foot.push(a.asked ? `Approved by ${a.approvedBy || "an administrator"}${a.at ? ` at ${when(a.at)}` : ""}.` : "Done without asking: the setup page lets this kind of change run without an approval link. It is logged.");
  if (receipt.reason) foot.push(`Reason: ${receipt.reason}`);
  if (receipt.changeId) foot.push(el("span", {}, "Change ID ", el("span", { className: "code" }, receipt.changeId)));
  $("foot").replaceChildren(...foot.map((line) => el("div", {}, line)));
}

app.ontoolresult = (result) => {
  const sc = result?.structuredContent;
  const receipt = (sc?.data || sc)?.receipt;
  if (receipt?.rows) render(receipt);
  else { $("card").hidden = true; $("empty").hidden = false; $("empty").textContent = result?.isError ? "Nothing was changed." : "No change to confirm."; }
};
app.onhostcontextchanged = (context) => theme(context);
app.connect().then(() => theme(app.getHostContext())).catch((error) => { $("empty").textContent = `Could not connect to the app: ${error?.message || error}`; });
