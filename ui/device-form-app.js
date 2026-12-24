// Vodia add-phone card (MCP App). The same fields as the PBX "Add Device" page. The person fills them in,
// and the card plans the change with plan_provision_mac and applies it through the normal approval.
// Build: node scripts/build-setting-card.mjs
import { App } from "@modelcontextprotocol/ext-apps";

const $ = (id) => document.getElementById(id);
const app = new App({ name: "Vodia Add Phone", version: "1.0.0" }, {}, { autoResize: true });
let data = null, pending = null, busy = false, wired = false;
const v = { extensions: [""], createMissing: false, name: "", mac: "", vendor: "", model: "", serial_number: "", sip_transport: "Default", t38: "Default", refresh_connection: "Automatic" };

const payload = (result) => { const sc = result?.structuredContent; return sc && typeof sc === "object" ? (sc.data && typeof sc.data === "object" ? sc.data : sc) : {}; };
const textOf = (result) => (result?.content || []).map((item) => item?.text || "").join("\n");
const el = (tag, props = {}, ...kids) => { const node = Object.assign(document.createElement(tag), props); for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) node.append(kid); return node; };
const theme = (context) => { const mode = context?.theme; if (mode === "dark" || mode === "light") document.documentElement.dataset.theme = mode; };
const lines = () => [...new Set(v.extensions.map((item) => item.trim()).filter(Boolean))];
const isYealink = () => v.vendor.toLowerCase() === "yealink";
const takesSerial = () => isYealink() || v.vendor.toLowerCase() === "grandstream";
const macOk = () => /^[0-9a-f]{12}$/i.test(v.mac.replace(/[^0-9a-f]/gi, ""));
const serialOk = () => !takesSerial() || (!isYealink() && !v.serial_number.trim()) || (isYealink() && v.serial_number === "#") || (/^[A-Za-z0-9._-]{6,128}$/.test(v.serial_number));
const problems = () => [!lines().length && "Enter the extension.", !macOk() && "The MAC address needs 12 letters and numbers (0-9, A-F).", !v.vendor && "Choose the vendor.", !v.model && "Choose the model.", !serialOk() && (isYealink() ? "Yealink needs the full serial number (6 or more characters), or # if you do not have it." : "The serial number needs 6 or more letters and numbers, or leave it empty.")].filter(Boolean);

function field(label, input, hint, error) { return el("div", { className: "f" }, el("label", {}, label), input, hint && el("div", { className: "hint" }, hint), error && el("div", { className: "err" }, error)); }
function text(key, label, props = {}, hint) {
  const input = el("input", { type: "text", value: v[key], disabled: busy, autocomplete: "off", ...props });
  input.addEventListener("input", () => { v[key] = input.value; update(); });
  return field(label, input, hint);
}
function choice(key, label, names) {
  return el("div", { className: "f full" }, el("div", { className: "lab" }, label), el("div", { className: "seg", role: "radiogroup" }, names.map((name) => {
    const input = el("input", { type: "radio", name: key, value: name, checked: v[key] === name, disabled: busy });
    input.addEventListener("change", () => { v[key] = name; draw(); });
    return el("label", { className: v[key] === name ? "on" : "" }, input, name);
  })));
}
function slots() {
  const box = el("div", { className: "f full" }, el("label", {}, "Extensions (one per line on the phone)"));
  v.extensions.forEach((value, index) => {
    const input = el("input", { type: "text", value, placeholder: index ? "Another extension" : "e.g. 7100", disabled: busy, autocomplete: "off" });
    input.addEventListener("input", () => { v.extensions[index] = input.value; update(); });
    const row = el("div", { style: "display:flex;gap:8px;margin-bottom:6px;align-items:center" }, el("span", { className: "code", style: "width:56px;flex:none;white-space:nowrap" }, `Line ${index + 1}`), input);
    if (v.extensions.length > 1) { const remove = el("button", { type: "button", disabled: busy, style: "padding:6px 12px" }, "Remove"); remove.addEventListener("click", () => { v.extensions.splice(index, 1); draw(); }); row.append(remove); }
    box.append(row);
  });
  const add = el("button", { type: "button", disabled: busy || v.extensions.length >= 16, style: "padding:6px 14px" }, "Add a line");
  add.addEventListener("click", () => { v.extensions.push(""); draw(); });
  const create = el("input", { type: "checkbox", checked: v.createMissing, disabled: busy, style: "width:auto;margin:0" }); create.addEventListener("change", () => { v.createMissing = create.checked; });
  box.append(add, el("label", { style: "display:flex;gap:8px;align-items:center;margin-top:10px;font-weight:500;color:var(--text)" }, create, "Create the extension if it does not exist"));
  return box;
}
function draw() {
  if (!data) return;
  const vendors = data.catalog.map((row) => row.vendor), models = data.catalog.find((row) => row.vendor === v.vendor)?.models || [];
  const vendor = el("select", { disabled: busy }, el("option", { value: "" }, "Choose\u2026"), vendors.map((name) => el("option", { value: name, selected: name === v.vendor }, name)));
  vendor.addEventListener("change", () => { v.vendor = vendor.value; v.model = ""; v.serial_number = ""; draw(); });
  const model = el("select", { disabled: busy || !v.vendor }, el("option", { value: "" }, v.vendor ? "Choose\u2026" : "Choose a vendor first"), models.map((name) => el("option", { value: name, selected: name === v.model }, name)));
  model.addEventListener("change", () => { v.model = model.value; update(); });
  $("form").replaceChildren(
    slots(),
    text("name", "Device name / description", { placeholder: "e.g. Front desk" }),
    el("div", { className: "f full" }, el("label", {}, "MAC address"), (() => { const input = el("input", { type: "text", value: v.mac, placeholder: "00:00:00:00:00:00", disabled: busy, autocomplete: "off" }); input.addEventListener("input", () => { v.mac = input.value; update(); }); return input; })()),
    field("Vendor", vendor), field("Model", model),
    isYealink() ? el("div", { className: "full" }, text("serial_number", "Serial number (Yealink)", { placeholder: "Full serial number, or # if you do not have it" }, "Yealink phones need the full serial number.")) : takesSerial() ? el("div", { className: "full" }, text("serial_number", "Serial number (optional)", { placeholder: "On the label of the phone" })) : null,
    choice("sip_transport", "Proposed SIP transport protocol", ["Default", "TLS", "TCP", "UDP"]),
    choice("t38", "Provision device to use T.38 for fax", ["Default", "On", "Off"]),
    choice("refresh_connection", "Device will refresh connection", ["Automatic", "No", "Yes"]));
  update();
}
function update() {
  const issues = problems();
  $("apply").disabled = busy || Boolean(pending) || issues.length > 0;
  $("apply").textContent = busy ? "Working\u2026" : "Add phone";
  $("approve").hidden = !pending?.link; $("approve").className = pending?.link ? "main" : "";
  $("finish").hidden = !pending; $("finish").disabled = busy;
  if (!busy && !pending && issues.length && (v.mac || lines().length || v.vendor)) say("wait", issues[0]); else if (!busy && !pending && !issues.length && $("status").className === "status wait") say("", "");
}
function say(kind, message) { $("status").className = `status ${kind}`; $("status").textContent = message; $("status").hidden = !message; }

const doneText = (result) => ({ out: textOf(result), waiting: /NOT DONE YET/.test(textOf(result)) });
async function finish() {
  busy = true; draw();
  try {
    const done = await app.callServerTool({ name: pending.applyTool, arguments: { change_id: pending.changeId, confirmation: pending.confirmation } });
    const { out, waiting } = doneText(done);
    if (waiting) { pending.link = (/https?:\/\/\S+\/approve#\S+/.exec(out) || [])[0] || pending.link; say("wait", "Waiting for approval. Approve it on the Vodia MCP page, then press \u201cI approved it\u201d."); return; }
    if (done.isError) { say("bad", out || "The change did not go through."); pending = null; return; }
    if (pending.stage === "extensions") { pending = null; busy = false; return await planPhone(); }
    say("good", `Saved: ${v.vendor} ${v.model} (${v.mac.replace(/[^0-9a-f]/gi, "").toUpperCase()}) is set up for extension${lines().length > 1 ? "s" : ""} ${lines().join(", ")}.`);
    try { await app.updateModelContext({ content: [{ type: "text", text: `The person added a ${v.vendor} ${v.model} with MAC ${v.mac.replace(/[^0-9a-f]/gi, "").toUpperCase()} to extension${lines().length > 1 ? "s" : ""} ${lines().join(", ")} using the add-phone card. It is saved.` }] }); } catch {}
    pending = null;
  } catch (error) { say("bad", String(error?.message || error)); } finally { busy = false; draw(); }
}
const phoneArgs = () => {
  const args = { domain: data.domain, mac: v.mac, extensions: lines(), vendor: v.vendor, model: v.model, sip_transport: v.sip_transport, t38: v.t38, refresh_connection: v.refresh_connection, reason: "Added with the add-phone card" };
  if (v.name.trim()) args.name = v.name.trim();
  if (isYealink() || (takesSerial() && v.serial_number.trim())) args.serial_number = v.serial_number.trim();
  return args;
};
const planOf = (made, stage, applyTool) => { const plan = payload(made); return { stage, applyTool, changeId: plan.changeId, confirmation: plan.confirmationRequired || plan.requiredConfirmation }; };
async function planPhone() {
  busy = true; say("", ""); draw();
  try {
    let made = await app.callServerTool({ name: data.apply.planTool, arguments: phoneArgs() });
    if (made.isError && v.createMissing && /does not exist/.test(textOf(made))) {
      const missing = [...textOf(made).matchAll(/Extension (\S+) does not exist/g)].map((m) => m[1]);
      const all = [];
      for (const ext of lines()) all.push(ext);
      // Create every line that is missing. The PBX is asked once per extension to find which ones those are.
      const toCreate = [];
      for (const ext of all) { const probe = await app.callServerTool({ name: data.apply.planTool, arguments: { ...phoneArgs(), extensions: [ext] } }); if (probe.isError && /does not exist/.test(textOf(probe))) toCreate.push(ext); }
      if (!toCreate.length && missing.length) toCreate.push(...missing);
      const batch = await app.callServerTool({ name: data.apply.batchPlanTool, arguments: { domain: data.domain, operations: toCreate.map((ext) => ({ action: "create", type: "extensions", accounts: ext })), reason: "Extensions for a new phone, from the add-phone card" } });
      if (batch.isError) { say("bad", textOf(batch) || "The extensions could not be planned."); return; }
      pending = planOf(batch, "extensions", data.apply.batchApplyTool);
      if (!pending.changeId || !pending.confirmation) { say("bad", "The plan came back without an id. Nothing was changed."); pending = null; return; }
      say("wait", `Creating extension${toCreate.length > 1 ? "s" : ""} ${toCreate.join(", ")} first.`);
      busy = false; draw(); return await finish();
    }
    if (made.isError) { say("bad", textOf(made) || "The change could not be planned."); return; }
    pending = planOf(made, "phone", data.apply.applyTool);
    if (!pending.changeId || !pending.confirmation) { say("bad", "The plan came back without an id. Nothing was changed."); pending = null; return; }
  } catch (error) { say("bad", String(error?.message || error)); pending = null; } finally { busy = false; draw(); }
  if (pending) await finish();
}
const apply = planPhone;
$("apply").addEventListener("click", apply);
$("finish").addEventListener("click", finish);
$("approve").addEventListener("click", () => pending?.link && app.openLink({ url: pending.link }).catch(() => {}));

app.ontoolresult = (result) => {
  const d = payload(result);
  if (!d?.catalog) { say("bad", textOf(result) || "No phone list to show."); return; }
  data = d; pending = null; $("where").textContent = d.domain;
  Object.assign(v, d.prefill || {}); v.extensions = d.prefill?.extensions?.length ? [...d.prefill.extensions] : d.prefill?.extension ? [d.prefill.extension] : [""]; v.mac = d.prefill?.mac || v.mac; say("", ""); draw();
};
app.onhostcontextchanged = (context) => theme(context);
app.connect().then(() => theme(app.getHostContext())).catch((error) => say("bad", `Could not connect to the app: ${error?.message || error}`));
