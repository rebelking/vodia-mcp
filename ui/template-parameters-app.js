// Vodia template parameter card (MCP App). Adds, changes or removes phone template parameters for one extension
// or a whole tenant. It plans with plan_template_parameter and applies through the normal approval.
// Build: node scripts/build-setting-card.mjs
import { App } from "@modelcontextprotocol/ext-apps";

const $ = (id) => document.getElementById(id);
const app = new App({ name: "Vodia Template Parameters", version: "1.0.0" }, {}, { autoResize: true });
let data = null, pending = null, busy = false;
const v = { level: "extension", extension: "", vendor: "", name: "", lines: [], text: "" };

const payload = (result) => { const sc = result?.structuredContent; return sc && typeof sc === "object" ? (sc.data && typeof sc.data === "object" ? sc.data : sc) : {}; };
const textOf = (result) => (result?.content || []).map((item) => item?.text || "").join("\n");
const el = (tag, props = {}, ...kids) => { const node = Object.assign(document.createElement(tag), props); for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) node.append(kid); return node; };
const theme = (context) => { const mode = context?.theme; if (mode === "dark" || mode === "light") document.documentElement.dataset.theme = mode; };
const row = () => data?.parameters?.find((item) => item.name === v.name);
const now = (item) => (item.set ? item.value : item.inherited);
const byLines = (item) => item.block && !/^\s*</.test(now(item));
const LINE = /^(\s*)([^\s#=<;][^=<]*?)\s*=\s*(.*?)\s*$/;
const KEY = /^[A-Za-z0-9][A-Za-z0-9_.$%{}\[\]-]{0,199}$/;
const target = () => (v.level === "tenant" ? `every ${v.vendor || ""} phone on ${data.domain}`.replace("  ", " ") : `extension ${v.extension.trim()}`);
// The card shows what was loaded. When the level or extension is typed anew, it has to be read again first.
const stale = () => data.level !== v.level || (v.level === "extension" && data.extension !== v.extension.trim());

function pick(name) {
  v.name = name; const item = row(); v.lines = []; v.text = "";
  if (!item) return;
  if (!byLines(item)) { v.text = item.block ? now(item) : item.value; return; }
  for (const text of now(item).split(/\r?\n/)) { const hit = LINE.exec(text); if (hit) v.lines.push({ key: hit[2], value: hit[3], was: hit[3], old: true, gone: false }); }
  v.lines.push({ key: "", value: "", old: false });
}
const changes = () => v.lines.flatMap((line) => line.old ? (line.gone ? [{ key: line.key, value: null }] : line.value.trim() !== line.was ? [{ key: line.key, value: line.value.trim() }] : []) : line.key.trim() || line.value.trim() ? [{ key: line.key.trim(), value: line.value.trim() }] : []);
function problem() {
  if (v.level === "extension" && !v.extension.trim()) return "Enter the extension, or choose the whole tenant.";
  if (stale()) return "Press Load to read what is set there now.";
  if (!v.vendor) return "Choose the phone vendor.";
  const item = row(); if (!item) return "Choose the parameter.";
  if (!byLines(item)) return v.text === (item.block ? now(item) : item.value) ? "-" : "";
  const list = changes(), names = v.lines.filter((line) => line.key.trim()).map((line) => line.key.trim());
  if (!list.length) return "-";
  const wrong = list.find((change) => !KEY.test(change.key));
  if (wrong) return wrong.key ? `"${wrong.key}" is not a valid setting name.` : "Enter the setting name.";
  if (new Set(names).size !== names.length) return "The same setting is in the list twice.";
  return "";
}

const field = (label, input, hint) => el("div", { className: "f full" }, el("label", {}, label, input), hint && el("div", { className: "hint" }, hint));
const say = (kind, message) => { $("status").className = `status ${kind}`; $("status").textContent = message; $("status").hidden = !message; };
const locked = () => busy || Boolean(pending);

function lineRow(line, index) {
  const key = el("input", { type: "text", value: line.key, placeholder: "Setting name", disabled: locked() || line.old, autocomplete: "off", spellcheck: false, ariaLabel: `Setting name ${index + 1}` });
  const value = el("input", { type: "text", className: "val", value: line.value, placeholder: "Value", disabled: locked() || line.gone, autocomplete: "off", spellcheck: false, ariaLabel: `Value ${index + 1}` });
  key.addEventListener("input", () => { line.key = key.value; update(); });
  value.addEventListener("input", () => { line.value = value.value; update(); });
  // A whole line pasted into the name box is split into name and value.
  key.addEventListener("paste", (event) => {
    const hits = (event.clipboardData?.getData("text") || "").split(/\r?\n/).map((text) => LINE.exec(text)).filter(Boolean);
    if (!hits.length) return;
    event.preventDefault(); v.lines.splice(index, 1, ...hits.map((hit) => ({ key: hit[2], value: hit[3], old: false }))); draw();
  });
  const remove = el("button", { type: "button", disabled: locked() }, line.gone ? "Keep" : "Remove");
  remove.addEventListener("click", () => { if (line.old) line.gone = !line.gone; else v.lines.splice(index, 1); draw(); });
  return el("div", { className: `line${line.gone ? " gone" : ""}` }, key, value, remove);
}
function editor(item) {
  const from = !item.set && item.inherited ? el("div", { className: "note full" }, `Nothing is set here yet. ${byLines(item) ? "These lines come" : "The value comes"} from the level above. Saving copies ${byLines(item) ? "them" : "it"} here.`) : null;
  if (byLines(item)) {
    const add = el("button", { type: "button", className: "small", disabled: locked() }, "Add another line");
    add.addEventListener("click", () => { v.lines.push({ key: "", value: "", old: false }); draw(); });
    return [from, el("div", { className: "f full" }, el("div", { className: "lab" }, "Settings lines"), el("div", { className: "lines" }, v.lines.map(lineRow)), el("div", { style: "margin-top:8px" }, add), el("div", { className: "hint" }, "Use the names and values from the phone maker. You can paste several lines at once. Comments stay as they are."))];
  }
  const input = item.block ? el("textarea", { value: v.text, disabled: locked(), spellcheck: false }) : el("input", { type: "text", value: v.text, placeholder: item.inherited, disabled: locked(), autocomplete: "off" });
  input.addEventListener("input", () => { v.text = input.value; update(); });
  return [from, field(item.block ? "Complete text" : "Value", input, "Empty takes over the value of the level above.")];
}
function draw() {
  if (!data) return;
  const level = el("div", { className: "f full" }, el("div", { className: "lab" }, "For"), el("div", { className: "seg", role: "radiogroup", ariaLabel: "For" }, [["extension", "One extension"], ["tenant", "Whole tenant"]].map(([value, name]) => {
    const input = el("input", { type: "radio", name: "level", value, checked: v.level === value, disabled: locked() });
    input.addEventListener("change", () => { v.level = value; if (value === "tenant") load(); else draw(); });
    return el("label", { className: v.level === value ? "on" : "" }, input, name);
  })));
  let who = null;
  if (v.level === "extension") {
    const input = el("input", { type: "text", value: v.extension, placeholder: "e.g. 2004", disabled: locked(), autocomplete: "off", ariaLabel: "Extension" }), go = el("button", { type: "button", className: "small", disabled: locked(), id: "load" }, "Load");
    input.addEventListener("input", () => { v.extension = input.value; update(); }); input.addEventListener("keydown", (event) => { if (event.key === "Enter" && v.extension.trim()) load(); });
    go.addEventListener("click", () => v.extension.trim() && load());
    who = el("div", { className: "f full" }, el("div", { className: "lab" }, "Extension"), el("div", { style: "display:flex;gap:8px" }, input, go));
  }
  const parts = [level, who];
  if (!stale()) {
    if (data.set.length) parts.push(el("div", { className: "f full set" }, el("div", { className: "lab" }, "Set here now"), data.set.map((item) => { const open = el("button", { type: "button", disabled: locked() }, item.display); open.addEventListener("click", () => load(item.vendor, item.name)); return open; })));
    const vendor = el("select", { disabled: locked() }, el("option", { value: "" }, "Choose\u2026"), data.vendors.map((name) => el("option", { value: name, selected: name === v.vendor }, name)));
    vendor.addEventListener("change", () => load(vendor.value));
    parts.push(field("Phone vendor", vendor));
    if (v.vendor) {
      const order = [...data.parameters].sort((a, b) => Number(b.block) - Number(a.block) || a.display.localeCompare(b.display));
      const list = el("select", { disabled: locked() }, el("option", { value: "" }, "Choose\u2026"), order.map((item) => el("option", { value: item.name, selected: item.name === v.name }, `${item.display}${item.set ? " (set)" : ""}`)));
      list.addEventListener("change", () => { pick(list.value); say("", ""); draw(); });
      parts.push(field("Parameter", list, "For a new phone setting, choose the vendor\u2019s General parameter and add a line."));
      if (row()) parts.push(...editor(row()));
    }
  }
  $("form").replaceChildren(...parts.filter(Boolean)); $("where").textContent = data.domain; update();
}
function update() {
  const issue = problem();
  $("apply").disabled = locked() || Boolean(issue);
  $("apply").textContent = busy ? "Working\u2026" : v.level === "tenant" ? "Save for the whole tenant" : v.extension.trim() ? `Save for ${v.extension.trim()}` : "Save";
  $("approve").hidden = !pending?.link; $("approve").className = pending?.link ? "main" : "";
  $("finish").hidden = !pending; $("finish").disabled = busy;
  if (locked()) return;
  if (issue && issue !== "-") say("wait", issue); else if ($("status").className === "status wait") say("", "");
}

async function load(vendor = v.vendor, name = "") {
  busy = true; update();
  try {
    const args = { domain: data.domain }; if (v.level === "extension") args.extension = v.extension.trim(); if (vendor) args.vendor = vendor;
    const got = await app.callServerTool({ name: "show_template_parameters", arguments: args });
    if (got.isError) { say("bad", textOf(got) || "The parameters could not be read."); return; }
    take(payload(got), name); say("", "");
  } catch (error) { say("bad", String(error?.message || error)); } finally { busy = false; draw(); }
}
function take(d, name = "") {
  data = d; v.level = d.level; if (d.level === "extension") v.extension = d.extension; v.vendor = d.vendor || "";
  const general = d.parameters.filter((item) => item.block);
  pick(name || (general.length === 1 ? general[0].name : ""));
}
async function save() {
  const item = row(), args = { domain: data.domain, parameter: item.name, reason: "Set with the template parameter card" };
  if (v.level === "extension") args.extension = v.extension.trim();
  if (byLines(item)) args.settings = changes(); else args.value = v.text;
  busy = true; say("", ""); draw();
  try {
    const made = await app.callServerTool({ name: data.apply.planTool, arguments: args });
    if (made.isError) { say("bad", textOf(made) || "The change could not be planned."); return; }
    const plan = payload(made); pending = { changeId: plan.changeId, confirmation: plan.confirmationRequired || plan.requiredConfirmation, what: item.display, target: target(), name: item.name, vendor: item.vendor };
    if (!pending.changeId || !pending.confirmation) { say("bad", "The plan came back without an id. Nothing was changed."); pending = null; }
  } catch (error) { say("bad", String(error?.message || error)); pending = null; } finally { busy = false; draw(); }
  if (pending) await finish();
}
async function finish() {
  busy = true; draw(); let saved = null;
  try {
    const done = await app.callServerTool({ name: data.apply.applyTool, arguments: { change_id: pending.changeId, confirmation: pending.confirmation } }), out = textOf(done);
    if (/NOT DONE YET|STILL APPLYING/.test(out)) { pending.link = (/https?:\/\/\S+\/approve#\S+/.exec(out) || [])[0] || pending.link; say("wait", "Waiting for approval. Approve it on the Vodia MCP page, then press \u201cI approved it\u201d."); return; }
    if (done.isError) { say("bad", out || "The change did not go through."); pending = null; return; }
    saved = pending; pending = null;
  } catch (error) { say("bad", String(error?.message || error)); } finally { busy = false; draw(); }
  if (!saved) return;
  await load(saved.vendor, saved.name);
  say("good", `Saved ${saved.what} for ${saved.target}. Phones use it after they download their settings again.`);
  try { await app.updateModelContext({ content: [{ type: "text", text: `The person saved ${saved.what} for ${saved.target} with the template parameter card. The phones have not downloaded it yet: offer plan_trigger_mac_provisioning.` }] }); } catch {}
}
$("apply").addEventListener("click", save);
$("finish").addEventListener("click", finish);
$("approve").addEventListener("click", () => pending?.link && app.openLink({ url: pending.link }).catch(() => {}));

app.ontoolresult = (result) => {
  const d = payload(result);
  if (!d?.vendors) { say("bad", textOf(result) || "No parameters to show."); return; }
  pending = null; take(d); say("", ""); draw();
};
app.onhostcontextchanged = (context) => theme(context);
app.connect().then(() => theme(app.getHostContext())).catch((error) => say("bad", `Could not connect to the app: ${error?.message || error}`));
