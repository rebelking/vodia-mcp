// Vodia setting choice card (MCP App). Shows the real choices for one dropdown or on/off setting,
// with the current value, and applies the chosen one through the normal plan + approval tools.
// Build: node scripts/build-setting-card.mjs
import { App } from "@modelcontextprotocol/ext-apps";

const $ = (id) => document.getElementById(id);
const app = new App({ name: "Vodia Setting", version: "1.0.0" }, {}, { autoResize: true });
let card = null, picked = null, pending = null, busy = false;

const payload = (result) => {
  const sc = result?.structuredContent;
  return sc && typeof sc === "object" ? (sc.data && typeof sc.data === "object" ? sc.data : sc) : {};
};
const textOf = (result) => (result?.content || []).map((item) => item?.text || "").join("\n");
const el = (tag, props = {}, ...kids) => {
  const node = Object.assign(document.createElement(tag), props);
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) node.append(kid);
  return node;
};
function theme(context) {
  const mode = context?.theme;
  if (mode === "dark" || mode === "light") document.documentElement.dataset.theme = mode;
}

function options() {
  const list = card.choices.map((row) => ({ value: row.value, label: row.label || row.value }));
  if (card.empty) list.unshift({ value: "", label: card.empty });
  return list;
}

function render() {
  if (!card) return;
  $("title").textContent = `${card.title} \u2014 ${card.targetTitle}${card.account ? ` ${card.account}` : ""}`;
  $("where").textContent = card.domain;
  const all = options(), filter = $("filter").value.trim().toLowerCase();
  $("filter-wrap").hidden = all.length <= 10;
  const shown = filter ? all.filter((row) => row.label.toLowerCase().includes(filter) || row.value.toLowerCase().includes(filter)) : all;
  $("list").replaceChildren(...shown.map((row) => {
    const id = `o-${encodeURIComponent(row.value) || "empty"}`;
    const input = el("input", { type: "radio", name: "choice", id, value: row.value, checked: row.value === picked, disabled: busy });
    input.addEventListener("change", () => { picked = row.value; pending = null; render(); });
    return el("label", { className: "row" + (row.value === picked ? " on" : ""), htmlFor: id }, input,
      el("span", { className: "label" }, row.label),
      row.value && row.label !== row.value ? el("span", { className: "code" }, row.value) : null,
      row.value === card.current ? el("span", { className: "now" }, "current") : null);
  }));
  if (!shown.length) $("list").replaceChildren(el("p", { className: "muted" }, "Nothing matches."));
  $("current").textContent = `Current saved ${card.title.toLowerCase()}: ${card.currentLabel}`;
  const changed = picked !== null && picked !== card.current;
  $("apply").disabled = busy || !changed || Boolean(pending);
  $("apply").textContent = busy ? "Working\u2026" : `Apply ${card.title.toLowerCase()}`;
  $("approve").hidden = !pending?.link;
  $("approve").className = pending?.link ? "main" : "";
  $("finish").hidden = !pending;
  $("finish").disabled = busy;
}

function say(kind, message) {
  $("status").className = `status ${kind}`;
  $("status").textContent = message;
  $("status").hidden = !message;
}

// Replace the VALUE placeholder anywhere in the plan arguments with the chosen value.
const fill = (value, chosen) => typeof value === "string" ? (value === card.apply.replace ? chosen : value)
  : Array.isArray(value) ? value.map((item) => fill(item, chosen))
  : value && typeof value === "object" ? Object.fromEntries(Object.entries(value).map(([key, item]) => [key === card.apply.replace ? chosen : key, fill(item, chosen)])) : value;

async function finish() {
  busy = true; render();
  try {
    const done = await app.callServerTool({ name: card.apply.applyTool, arguments: { change_id: pending.changeId, confirmation: pending.confirmation } });
    const text = textOf(done);
    if (/NOT DONE YET/.test(text)) {
      pending.link = (/https?:\/\/\S+\/approve#\S+/.exec(text) || [])[0] || pending.link;
      say("wait", "Waiting for approval. Approve it on the Vodia MCP page, then press \u201cI approved it\u201d.");
      return;
    }
    if (done.isError) { say("bad", text || "The change did not go through."); pending = null; return; }
    const check = payload(done).fieldCheck;
    if (check && check.notApplied?.length) {
      say("bad", `The PBX did not keep the new value. It still has: ${check.notApplied.map((row) => row.now ?? "").join(", ") || "the old value"}.`);
    } else {
      const label = options().find((row) => row.value === picked)?.label ?? picked;
      card.current = picked; card.currentLabel = label;
      say("good", check ? `Saved and checked: ${card.title} is now ${label}.` : `Saved: ${card.title} is now ${label}.`);
      try { await app.updateModelContext({ content: [{ type: "text", text: `The person set ${card.title} (${card.field}) on ${card.targetTitle.toLowerCase()} ${card.account || card.domain} to ${label} (${picked}) using the setting card. It is saved.` }] }); } catch {}
    }
    pending = null;
  } catch (error) {
    say("bad", String(error?.message || error));
  } finally { busy = false; render(); }
}

async function apply() {
  if (picked === null || picked === card.current) return;
  busy = true; say("", ""); render();
  try {
    const made = await app.callServerTool({ name: card.apply.planTool, arguments: fill(card.apply.planArgs, picked) });
    if (made.isError) { say("bad", textOf(made) || "The change could not be planned."); return; }
    const plan = payload(made);
    pending = { changeId: plan.changeId, confirmation: plan.confirmationRequired || plan.requiredConfirmation };
    if (!pending.changeId || !pending.confirmation) { say("bad", "The plan came back without an id. Nothing was changed."); pending = null; return; }
  } catch (error) {
    say("bad", String(error?.message || error)); pending = null;
  } finally { busy = false; render(); }
  if (pending) await finish();
}

$("apply").addEventListener("click", apply);
$("finish").addEventListener("click", finish);
$("approve").addEventListener("click", () => pending?.link && app.openLink({ url: pending.link }).catch(() => {}));
$("filter").addEventListener("input", render);

app.ontoolresult = (result) => {
  const data = payload(result);
  if (!data?.choices) { say("bad", textOf(result) || "No choices to show."); return; }
  card = data; picked = data.current; pending = null; say("", ""); render();
};
app.onhostcontextchanged = (context) => theme(context);
app.connect().then(() => theme(app.getHostContext())).catch((error) => say("bad", `Could not connect to the app: ${error?.message || error}`));
