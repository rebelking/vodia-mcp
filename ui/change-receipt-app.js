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
const REPORT_WORDS = { ok: "\u2713 OK", bad: "\u2717 Problem", unchecked: "Check", skipped: "Skipped" };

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
  const words = receipt.kind === "report" ? REPORT_WORDS : WORDS;
  $("rows").replaceChildren(...receipt.rows.map((row) => el("div", { className: `row${row.status === "bad" ? " badrow" : ""}` },
    el("div", { className: "label" }, row.label),
    el("span", { className: `chip ${row.status}` }, words[row.status] || row.status),
    row.before !== undefined || row.after !== undefined ? el("div", { className: "change" }, el("span", { className: "from" }, show(row.before)), el("span", { className: "arrow" }, "\u2192"), el("strong", {}, show(row.after))) : null,
    row.note ? el("div", { className: "note" }, row.note) : null)));
  const a = receipt.kind === "report" ? null : receipt.approval, foot = [];
  if (a) foot.push(a.asked ? `Approved by ${a.approvedBy || "an administrator"}${a.at ? ` at ${when(a.at)}` : ""}.` : "Done without asking: the setup page lets this kind of change run without an approval link. It is logged.");
  if (receipt.reason) foot.push(`Reason: ${receipt.reason}`);
  if (receipt.changeId) foot.push(el("span", {}, "Change ID ", el("span", { className: "code" }, receipt.changeId)));
  $("foot").replaceChildren(...foot.map((line) => el("div", {}, line)));
}

// A change waiting for a person: show the approval page as a button, so the link is never lost in the chat.
function waiting(url) {
  $("card").hidden = true; $("empty").hidden = false;
  const open = el("button", { className: "approve", type: "button" }, "Open the approval page");
  open.addEventListener("click", async () => {
    try { const { isError } = await app.openLink({ url }); if (isError) throw new Error("blocked"); }
    catch { window.open(url, "_blank", "noopener"); }
  });
  $("empty").replaceChildren(
    el("div", { className: "waithead" }, "Waiting for your approval"),
    el("div", { className: "waitsub" }, "Nothing has changed yet. Open the approval page, check the change and approve it there."),
    open,
    el("div", { className: "waitlink" }, el("a", { href: url, target: "_blank", rel: "noopener" }, url)));
};

app.ontoolresult = (result) => {
  const sc = result?.structuredContent;
  const receipt = (sc?.data || sc)?.receipt || sc?.meta?.receipt;
  const text = (result?.content || []).map((part) => part?.text || "").join(" ");
  const link = /NOT DONE YET[\s\S]*?(https:\/\/[^\s"'<>]+\/approve#[\w-]+)/.exec(text)?.[1];
  // Free mode: no card at all. The AI app says the one-line receipt in the chat instead.
  if (receipt?.quiet) { $("card").hidden = true; $("empty").hidden = true; document.body.style.display = "none"; return; }
  if (receipt?.rows) render(receipt);
  else if (link) waiting(link);
  else { $("card").hidden = true; $("empty").hidden = false; $("empty").textContent = result?.isError ? "Nothing was changed." : "No change to confirm."; }
};
app.onhostcontextchanged = (context) => theme(context);
app.connect().then(() => theme(app.getHostContext())).catch((error) => { $("empty").textContent = `Could not connect to the app: ${error?.message || error}`; });
