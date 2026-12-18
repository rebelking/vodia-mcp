// Vodia add-phone card (MCP App). The same fields as the PBX "Add Device" page. The person fills them in,
// and the card plans the change with plan_provision_mac and applies it through the normal approval.
// Build: node scripts/build-setting-card.mjs
import { App } from "@modelcontextprotocol/ext-apps";

const $ = (id) => document.getElementById(id);
const app = new App({ name: "Vodia Add Phone", version: "1.0.0" }, {}, { autoResize: true });
let data = null, pending = null, busy = false, wired = false;
const v = { extension: "", name: "", mac: "", vendor: "", model: "", serial_number: "", sip_transport: "Default", t38: "Default", refresh_connection: "Automatic" };

const payload = (result) => { const sc = result?.structuredContent; return sc && typeof sc === "object" ? (sc.data && typeof sc.data === "object" ? sc.data : sc) : {}; };
const textOf = (result) => (result?.content || []).map((item) => item?.text || "").join("\n");
const el = (tag, props = {}, ...kids) => { const node = Object.assign(document.createElement(tag), props); for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) node.append(kid); return node; };
const theme = (context) => { const mode = context?.theme; if (mode === "dark" || mode === "light") document.documentElement.dataset.theme = mode; };
const isYealink = () => v.vendor.toLowerCase() === "yealink";
const macOk = () => /^[0-9a-f]{12}$/i.test(v.mac.replace(/[^0-9a-f]/gi, ""));
const serialOk = () => !isYealink() || v.serial_number === "#" || (/^[A-Za-z0-9._-]{6,128}$/.test(v.serial_number));
const problems = () => [!v.extension.trim() && "Enter the extension.", !macOk() && "The MAC address needs 12 letters and numbers (0-9, A-F).", !v.vendor && "Choose the vendor.", !v.model && "Choose the model.", !serialOk() && "Yealink needs the full serial number (6 or more characters), or # if you do not have it."].filter(Boolean);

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
function draw() {
  if (!data) return;
  const vendors = data.catalog.map((row) => row.vendor), models = data.catalog.find((row) => row.vendor === v.vendor)?.models || [];
  const vendor = el("select", { disabled: busy }, el("option", { value: "" }, "Choose\u2026"), vendors.map((name) => el("option", { value: name, selected: name === v.vendor }, name)));
  vendor.addEventListener("change", () => { v.vendor = vendor.value; v.model = ""; if (!isYealink()) v.serial_number = ""; draw(); });
  const model = el("select", { disabled: busy || !v.vendor }, el("option", { value: "" }, v.vendor ? "Choose\u2026" : "Choose a vendor first"), models.map((name) => el("option", { value: name, selected: name === v.model }, name)));
  model.addEventListener("change", () => { v.model = model.value; update(); });
  $("form").replaceChildren(
    text("extension", "Extension", { placeholder: "e.g. 7100" }, "The extension this phone belongs to. It must already exist."),
    text("name", "Device name / description", { placeholder: "e.g. Front desk" }),
    el("div", { className: "f full" }, el("label", {}, "MAC address"), (() => { const input = el("input", { type: "text", value: v.mac, placeholder: "00:00:00:00:00:00", disabled: busy, autocomplete: "off" }); input.addEventListener("input", () => { v.mac = input.value; update(); }); return input; })()),
    field("Vendor", vendor), field("Model", model),
    isYealink() ? el("div", { className: "full" }, text("serial_number", "Serial number (Yealink)", { placeholder: "Full serial number, or # if you do not have it" }, "Yealink phones need the full serial number.")) : null,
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
  if (!busy && !pending && issues.length && (v.mac || v.extension || v.vendor)) say("wait", issues[0]); else if (!busy && !pending && !issues.length && $("status").className === "status wait") say("", "");
}
function say(kind, message) { $("status").className = `status ${kind}`; $("status").textContent = message; $("status").hidden = !message; }

async function finish() {
  busy = true; draw();
  try {
    const done = await app.callServerTool({ name: data.apply.applyTool, arguments: { change_id: pending.changeId, confirmation: pending.confirmation } });
    const out = textOf(done);
    if (/NOT DONE YET/.test(out)) { pending.link = (/https?:\/\/\S+\/approve#\S+/.exec(out) || [])[0] || pending.link; say("wait", "Waiting for approval. Approve it on the Vodia MCP page, then press \u201cI approved it\u201d."); return; }
    if (done.isError) { say("bad", out || "The change did not go through."); pending = null; return; }
    say("good", `Saved: ${v.vendor} ${v.model} (${v.mac.replace(/[^0-9a-f]/gi, "").toUpperCase()}) is set up for extension ${v.extension}.`);
    try { await app.updateModelContext({ content: [{ type: "text", text: `The person added a ${v.vendor} ${v.model} with MAC ${v.mac.replace(/[^0-9a-f]/gi, "").toUpperCase()} to extension ${v.extension} using the add-phone card. It is saved.` }] }); } catch {}
    pending = null;
  } catch (error) { say("bad", String(error?.message || error)); } finally { busy = false; draw(); }
}
async function apply() {
  busy = true; say("", ""); draw();
  const args = { domain: data.domain, mac: v.mac, extension: v.extension.trim(), vendor: v.vendor, model: v.model, sip_transport: v.sip_transport, t38: v.t38, refresh_connection: v.refresh_connection, reason: "Added with the add-phone card" };
  if (v.name.trim()) args.name = v.name.trim();
  if (isYealink()) args.serial_number = v.serial_number.trim();
  try {
    const made = await app.callServerTool({ name: data.apply.planTool, arguments: args });
    if (made.isError) { say("bad", textOf(made) || "The change could not be planned."); return; }
    const plan = payload(made);
    pending = { changeId: plan.changeId, confirmation: plan.confirmationRequired || plan.requiredConfirmation };
    if (!pending.changeId || !pending.confirmation) { say("bad", "The plan came back without an id. Nothing was changed."); pending = null; return; }
  } catch (error) { say("bad", String(error?.message || error)); pending = null; } finally { busy = false; draw(); }
  if (pending) await finish();
}
$("apply").addEventListener("click", apply);
$("finish").addEventListener("click", finish);
$("approve").addEventListener("click", () => pending?.link && app.openLink({ url: pending.link }).catch(() => {}));

app.ontoolresult = (result) => {
  const d = payload(result);
  if (!d?.catalog) { say("bad", textOf(result) || "No phone list to show."); return; }
  data = d; pending = null; $("where").textContent = d.domain;
  Object.assign(v, d.prefill || {}); v.mac = d.prefill?.mac || v.mac; say("", ""); draw();
};
app.onhostcontextchanged = (context) => theme(context);
app.connect().then(() => theme(app.getHostContext())).catch((error) => say("bad", `Could not connect to the app: ${error?.message || error}`));
