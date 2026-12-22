// Vodia PBX restart card (MCP App): when to restart and what to restart, from the PBX's own Restart page.
// Nothing is picked for the person. The choice goes through the normal plan + approval tools.
// Build: node scripts/build-setting-card.mjs
import { App } from "@modelcontextprotocol/ext-apps";

const $ = (id) => document.getElementById(id);
const app = new App({ name: "Vodia PBX restart", version: "1.0.0" }, {}, { autoResize: true });
let card = null, when = null, type = null, pending = null, busy = false, done = false;

const payload = (result) => { const sc = result?.structuredContent; return sc && typeof sc === "object" ? (sc.data && typeof sc.data === "object" ? sc.data : sc) : {}; };
const textOf = (result) => (result?.content || []).map((item) => item?.text || "").join("\n");
const el = (tag, props = {}, ...kids) => { const node = Object.assign(document.createElement(tag), props); for (const kid of kids.flat()) if (kid) node.append(kid); return node; };
const theme = (context) => { const mode = context?.theme; if (mode === "dark" || mode === "light") document.documentElement.dataset.theme = mode; };
function say(kind, message) { $("status").className = `status ${kind}`; $("status").textContent = message; $("status").hidden = !message; }

function group(name, list, picked, pick, off) {
  return list.map((row, i) => {
    const id = `${name}-${i}`, input = el("input", { type: "radio", name, id, checked: row.value === picked, disabled: busy || done || Boolean(pending) || off });
    input.addEventListener("change", () => { pick(row.value); render(); });
    return el("label", { className: `row${row.value === picked ? " on" : ""}${off ? " off" : ""}`, htmlFor: id }, input,
      el("span", { className: "label" }, el("span", { className: "name" }, row.label), row.note ? el("span", { className: `note${row.value === "force" ? " hot" : ""}` }, row.note) : null));
  });
}
function render() {
  if (!card) return;
  const cancel = when === "", choices = card.when.filter((o) => o.value !== "" || card.waiting);
  $("calls").textContent = card.calls === null ? "" : card.calls === 0 ? "No calls right now" : `${card.calls} call${card.calls === 1 ? "" : "s"} right now`;
  $("calls").className = `chip${card.calls ? " hot" : ""}`; $("calls").hidden = card.calls === null;
  $("waiting").hidden = !card.waiting || done;
  if (card.waiting) $("waiting").textContent = `A restart is already waiting: ${card.waiting.whenLabel} (${card.waiting.typeLabel}).`;
  $("when").replaceChildren(...group("when", choices, when, (v) => { when = v; }));
  $("what-wrap").hidden = cancel;
  $("what").replaceChildren(...group("what", card.type, type, (v) => { type = v; }));
  $("limited").hidden = card.fromPage;
  $("off").hidden = card.allowed || done;
  if (!card.allowed) $("off").textContent = `"${card.switchName}" is off. Turn it on on the setup page, then press the button.`;
  $("setup").hidden = card.allowed || !card.setupUrl || done;
  const ready = when !== null && (cancel || type !== null);
  $("go").hidden = Boolean(pending) || done; $("go").disabled = busy || !ready;
  $("go").textContent = busy ? "Working\u2026" : cancel ? "Cancel the waiting restart" : when === "force" ? "Restart now" : "Save this restart";
  $("approve").hidden = !pending?.link || busy; $("finish").hidden = !pending; $("finish").disabled = busy;
  $("finish").textContent = busy ? "Checking\u2026" : "I approved it";
}

async function finish() {
  busy = true; render();
  try {
    for (let n = 0; ; n++) {
      const result = await app.callServerTool({ name: "apply_maintenance_change", arguments: { change_id: pending.changeId, confirmation: pending.confirmation } });
      const text = textOf(result);
      if (/NOT DONE YET/.test(text)) { pending.link = (/https?:\/\/\S+\/approve#\S+/.exec(text) || [])[0] || pending.link; say("wait", "Not restarted yet. Approve it on the Vodia MCP page, then press \u201cI approved it\u201d."); return; }
      if (/STILL APPLYING/.test(text) && n < 160) { say("wait", "Approved. The PBX is working on it\u2026"); await new Promise((r) => setTimeout(r, 4000)); continue; }
      const bad = result.isError || (payload(result).rows || []).some((row) => row.status === "bad"), message = text.split("\n")[0];
      say(bad ? "bad" : "good", message); done = true; pending = null;
      try { await app.updateModelContext({ content: [{ type: "text", text: `From the PBX restart card: ${message}` }] }); } catch {}
      return;
    }
  } catch (error) { say("bad", `${error?.message || error}. The answer was lost, so check the PBX before trying again.`); }
  finally { busy = false; render(); }
}
async function go() {
  busy = true; say("", ""); render();
  try {
    const made = await app.callServerTool({ name: "plan_pbx_restart", arguments: { when, ...(when === "" ? {} : { type }), reason: when === "" ? "Cancelled on the restart card" : "Chosen on the restart card" } });
    if (made.isError) { say("bad", textOf(made)); return; }
    const plan = payload(made);
    if (!plan.changeId || !plan.requiredConfirmation) { say("bad", "The plan came back without an id. Nothing was changed."); return; }
    pending = { changeId: plan.changeId, confirmation: plan.requiredConfirmation };
  } catch (error) { say("bad", String(error?.message || error)); }
  finally { busy = false; render(); }
  if (pending) await finish();
}
$("go").addEventListener("click", go);
$("finish").addEventListener("click", finish);
$("approve").addEventListener("click", () => pending?.link && app.openLink({ url: pending.link }).catch(() => {}));
$("setup").addEventListener("click", () => app.openLink({ url: card.setupUrl }).catch(() => {}));
app.ontoolresult = (result) => {
  const data = payload(result);
  if (!data?.when) { say("bad", textOf(result) || "No choices to show."); return; }
  card = data; when = null; type = data.type.length === 1 ? data.type[0].value : null; pending = null; done = false; say("", ""); render();
};
app.onhostcontextchanged = theme;
app.connect().then(() => theme(app.getHostContext())).catch((error) => say("bad", `Could not connect to the app: ${error?.message || error}`));
