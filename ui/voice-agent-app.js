// Vodia voice agent builder card (MCP App). The person picks a template and a kind of business, edits the
// greeting, instructions, voice and transfers, and presses Create agent. The card makes the account if it is
// new (plan_account_batch), then the AI script (plan_voice_agent); both go through the normal approval.
// Build: node scripts/build-setting-card.mjs
import { App } from "@modelcontextprotocol/ext-apps";

const $ = (id) => document.getElementById(id);
const app = new App({ name: "Vodia Voice Agent Builder", version: "1.0.0" }, {}, { autoResize: true });
let data = null, pending = null, busy = false, step = "template", outcome = "";
const v = { template: "ai-voice-agent", companyType: "", company: "", agent: "", name: "", voice: "marin", model: "gpt-realtime-2.1", greeting: "", greetingEs: "", transferMode: "direct", instructions: "", transfers: [], fallback: "", fallbackSeconds: 10, details: [], webhook: "", keyFrom: "saved", exists: false };

const payload = (result) => { const sc = result?.structuredContent; return sc && typeof sc === "object" ? (sc.data && typeof sc.data === "object" ? sc.data : sc) : {}; };
const textOf = (result) => (result?.content || []).map((item) => item?.text || "").join("\n");
const el = (tag, props = {}, ...kids) => { const node = Object.assign(document.createElement(tag), props); for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) node.append(kid); return node; };
const theme = (context) => { const mode = context?.theme; if (mode === "dark" || mode === "light") document.documentElement.dataset.theme = mode; };
const say = (kind, message) => { $("status").className = `status ${kind}`; $("status").textContent = message; $("status").hidden = !message; };
const accountLabel = (row) => `${row.number}${row.name ? ` \u2013 ${row.name}` : ""}`;
const targets = () => (data?.accounts || []).filter((row) => row.type !== "ivrnodes" || row.number !== v.agent.trim());

function head(n, title, hint) { return el("div", { className: "sec full" }, el("div", { className: "sec-h" }, el("span", { className: "num" }, n), title), hint && el("div", { className: "hint" }, hint)); }
function input(key, label, props = {}, hint) {
  const box = el(props.rows ? "textarea" : "input", { value: v[key], disabled: busy, autocomplete: "off", ...props });
  box.addEventListener("input", () => { v[key] = box.value; check(); });
  return el("div", { className: `f ${props.full ? "full" : ""}` }, el("label", {}, label), box, hint && el("div", { className: "hint" }, hint));
}
function select(label, value, options, onchange, full) {
  const box = el("select", { disabled: busy }, options.map(([val, text]) => el("option", { value: val, selected: String(val) === String(value) }, text)));
  box.addEventListener("change", () => onchange(box.value));
  return el("div", { className: `f ${full ? "full" : ""}` }, el("label", {}, label), box);
}

function templatePicker() {
  const groups = [...new Set(data.templates.map((t) => t.group))];
  return el("div", { className: "full" }, groups.map((group) => el("div", { className: "group" }, el("div", { className: "group-h" }, group),
    data.templates.filter((t) => t.group === group).map((t) => {
      const row = el("button", { type: "button", className: `tpl ${t.ready ? "" : "later"}`, disabled: busy || !t.ready }, el("b", {}, t.name), el("span", {}, t.text), !t.ready && el("em", {}, "Coming next"));
      row.addEventListener("click", () => { v.template = t.id; step = "build"; draw(); });
      return row;
    }))));
}

function usePreset(id) {
  const preset = data.presets.find((p) => p.id === id), text = data.presetText[id];
  if (!preset || !text) return;
  const fill = (s) => s.replaceAll("{company}", v.company.trim() || "our company");
  v.companyType = id; v.greeting = fill(text.greeting); v.instructions = fill(text.instructions);
  v.details = [...preset.details];
  // Match each suggested destination to an extension with a similar name, where there is one.
  v.transfers = preset.transfers.map((name) => {
    const words = name.toLowerCase().split(/\s+/);
    const hit = targets().find((row) => words.some((word) => word.length > 3 && row.name.toLowerCase().includes(word)));
    return { name, number: hit?.number || "" };
  });
  if (!v.name.trim()) v.name = `${v.company.trim() || preset.name} assistant`;
  draw();
}

function transfersBox() {
  const box = el("div", { className: "full" });
  v.transfers.forEach((row, index) => {
    const name = el("input", { value: row.name, placeholder: "e.g. Front desk", disabled: busy });
    name.addEventListener("input", () => { row.name = name.value; check(); });
    const to = el("select", { disabled: busy }, el("option", { value: "" }, "Choose extension\u2026"), targets().map((acc) => el("option", { value: acc.number, selected: acc.number === row.number }, accountLabel(acc))));
    to.addEventListener("change", () => { row.number = to.value; check(); });
    const remove = el("button", { type: "button", className: "small", disabled: busy }, "Remove");
    remove.addEventListener("click", () => { v.transfers.splice(index, 1); draw(); });
    box.append(el("div", { className: "trow" }, name, to, remove));
  });
  const add = el("button", { type: "button", className: "small", disabled: busy || v.transfers.length >= 30 }, "Add a destination");
  add.addEventListener("click", () => { v.transfers.push({ name: "", number: "" }); draw(); });
  box.append(add);
  return box;
}

function keyBox() {
  const saved = data.keys?.openai?.saved;
  const options = [["saved", saved ? `${data.keys.openai.forTenant ? "This tenant's OpenAI key" : "Shared OpenAI key"} from the setup page (ends in ${data.keys.openai.endsWith})` : "OpenAI key saved on the setup page (none saved yet)"],
    ...data.keyFromAgents.filter((n) => n !== v.agent.trim()).map((n) => [n, `Reuse the key in voice agent ${n}`])];
  return el("div", { className: "full" }, select("OpenAI key", v.keyFrom, options, (value) => { v.keyFrom = value; check(); }, true),
    el("div", { className: "hint" }, "The key is never shown here or in the chat. It goes into the script only when the approved change is sent to the PBX. Save or change keys in Vodia MCP setup, AI voice agents."));
}

// Everything between this tenant and OpenAI, in order, with a button for each thing that is missing.
const MARK = { ok: "\u2713", todo: "\u2022", waiting: "\u2022", unknown: "?" };
let projectId = "";
function setupBox() {
  const setup = data.openaiSetup;
  if (!setup) return null;
  const stopped = busy || Boolean(pending);
  const again = el("button", { type: "button", className: "small", disabled: stopped }, "Check again");
  again.addEventListener("click", async () => { busy = true; draw(); await checkRoute(); busy = false; say("", ""); draw(); });
  return el("div", { className: "full" },
    el("div", { className: `status ${setup.status === "ready" ? "good" : setup.status === "todo" ? "bad" : "wait"}` }, setup.summary),
    setup.steps.map((row) => {
      const parts = [el("div", { className: "sname" }, row.title), el("div", { className: "hint" }, row.text)];
      if (row.needsProject && !row.project) {
        const box = el("input", { value: projectId, placeholder: "proj_\u2026", disabled: stopped, autocomplete: "off", ariaLabel: "OpenAI project ID" });
        box.addEventListener("input", () => { projectId = box.value.trim(); });
        parts.push(el("div", { className: "f sgap" }, box));
      }
      const buttons = [];
      if (row.fix) {
        const button = el("button", { type: "button", className: "small", disabled: stopped }, row.fixLabel);
        button.addEventListener("click", () => {
          if (row.needsProject && !row.project && !/^proj_[A-Za-z0-9]{8,64}$/.test(projectId)) { say("bad", "Type the OpenAI project ID. It starts with proj_."); return; }
          fixRoute(row.needsProject && !row.project ? { ...row, fix: { ...row.fix, arguments: { ...row.fix.arguments, project_id: projectId } } } : row);
        });
        buttons.push(button);
      }
      if (row.link) { const open = el("button", { type: "button", className: "small" }, row.linkLabel); open.addEventListener("click", () => app.openLink({ url: row.link }).catch(() => {})); buttons.push(open); }
      if (buttons.length) parts.push(el("div", { className: "sgap" }, buttons));
      if (row.byHand && row.status !== "ok") {
        const page = el("button", { type: "button", className: "small" }, "Open OpenAI's webhook page"); page.addEventListener("click", () => app.openLink({ url: row.byHand.page }).catch(() => {}));
        parts.push(el("details", { className: "hint sgap" }, el("summary", {}, "Do it by hand instead"), el("div", {}, "Address: ", el("code", {}, row.byHand.address)), el("div", {}, "Event: ", el("code", {}, row.byHand.event)), page));
      }
      return el("div", { className: "step" }, el("span", { className: `mark ${row.status}` }, MARK[row.status]), el("div", { className: "sbody" }, parts));
    }), again);
}
async function openBuilder() {
  busy = true; draw();
  try { const shown = await app.callServerTool({ name: "show_voice_agent_builder", arguments: { domain: data.domain } }); busy = false; if (shown.isError) say("bad", textOf(shown)); else app.ontoolresult(shown); }
  catch (error) { say("bad", String(error?.message || error)); } finally { busy = false; draw(); }
}
async function fixRoute(row) {
  busy = true; draw();
  try {
    const made = await app.callServerTool({ name: row.fix.tool, arguments: row.fix.arguments });
    if (made.isError) { say("bad", textOf(made) || "The fix could not be planned."); return; }
    pending = planOf(made, "route", payload(made).applyWith || data.apply.applyTool);
    if (!pending.changeId || !pending.confirmation) { say("bad", "The plan came back without an id. Nothing was changed."); pending = null; return; }
    say("wait", `${row.fixLabel}\u2026`);
  } catch (error) { say("bad", String(error?.message || error)); pending = null; } finally { busy = false; draw(); }
  if (pending) await finish();
}
async function checkRoute() {
  try {
    const [setup, route] = await Promise.all([app.callServerTool({ name: "check_openai_setup", arguments: { domain: data.domain } }), step === "build" ? app.callServerTool({ name: "check_voice_agent_route", arguments: { domain: data.domain, ...(v.exists ? { agent: v.agent.trim() } : {}) } }) : null]);
    const now = payload(setup).openaiSetup, way = route && payload(route).openaiRoute;
    if (now) { data.openaiSetup = now; if (Object.hasOwn(payload(setup), "canWrite")) data.canWrite = payload(setup).canWrite; }
    if (way) data.openaiRoute = way;
  } catch {}
}

function draw() {
  if (!data) return;
  if (step === "setup") {
    $("back").hidden = true;
    $("form").replaceChildren(el("div", { className: "full" }, setupBox()));
    check(); return;
  }
  $("back").hidden = step !== "build" || Boolean(data.editing);
  if (step === "template") { $("form").replaceChildren(head("1", "Pick a template", "The same choices as the PBX's new voice agent page."), templatePicker()); check(); return; }
  const agentRow = data.agents.find((row) => row.number === v.agent.trim());
  v.exists = Boolean(agentRow);
  $("form").replaceChildren(
    head("1", "The business", "Pick the kind of business and its name. This fills in a starting point you can change below."),
    input("company", "Business name", { placeholder: "e.g. Grand Maple Hotel" }),
    select("Kind of business", v.companyType, [["", "Choose\u2026"], ...data.presets.map((p) => [p.id, p.name])], (value) => usePreset(value)),
    head("2", "Basics"),
    input("agent", "Agent number", { placeholder: data.suggestedNumber }, v.agent.trim() ? (v.exists ? "This voice agent exists. Its script will be replaced." : "A new voice agent with this number will be created.") : ""),
    input("name", "Agent name", { placeholder: "e.g. Maple Concierge" }),
    select("Voice", v.voice, data.voices.map((name) => [name, name[0].toUpperCase() + name.slice(1)]), (value) => { v.voice = value; }),
    select("Model", v.model, data.models.map((name) => [name, name]), (value) => { v.model = value; }),
    head("3", "Greeting and personality"),
    input("greeting", "What it says when it answers", { full: true, placeholder: "Thank you for calling\u2026" }),
    input("greetingEs", "Spanish greeting (optional)", { full: true, placeholder: "Gracias por llamar\u2026" }, "With a Spanish greeting the agent speaks both languages."),
    input("instructions", "Instructions: what the business does, what to handle, tone, rules", { full: true, rows: 8 }),
    head("4", "Who it can transfer to", "Pick from the tenant's real extensions, ring groups and queues. Callers can't be sent anywhere else."),
    transfersBox(),
    select("How to transfer", v.transferMode, [["direct", "Connect the caller right away"], ["screened", "Ask the employee first, then connect"]], (value) => { v.transferMode = value; }, true),
    head("5", "If something goes wrong"),
    select("Fallback destination", v.fallback, [["", "None"], ...targets().map((acc) => [acc.number, accountLabel(acc)])], (value) => { v.fallback = value; check(); }),
    select("Hand over if the AI hasn't answered after", v.fallbackSeconds, [[5, "5 seconds"], [8, "8 seconds"], [10, "10 seconds"], [12, "12 seconds"]], (value) => { v.fallbackSeconds = Number(value); }),
    head("6", "Details to collect", "Comma separated. The agent saves them during the call; add a webhook to receive them."),
    (() => { const box = el("input", { value: v.details.join(", "), disabled: busy, placeholder: "name, phone number, reason for calling" }); box.addEventListener("input", () => { v.details = box.value.split(",").map((s) => s.trim()).filter(Boolean); }); return el("div", { className: "f full" }, el("label", {}, "Details"), box); })(),
    input("webhook", "Webhook for collected details (optional)", { full: true, placeholder: "https://\u2026" }),
    head("7", "AI provider", "What OpenAI and the PBX need before callers reach this agent."), keyBox(), setupBox());
  check();
}

const problems = () => step !== "build" ? ["Pick a template."] : [
  // Without it the account would be made and its script refused: an agent that does nothing.
  data.canWrite === false && "Turn on \u201cSensitive settings\u201d on the Vodia MCP setup page, then press Check again under AI provider. Saving an agent's script needs it.",
  !/^\d{2,8}$/.test(v.agent.trim()) && "Enter the agent number (digits).",
  v.agent.trim() && !v.exists && data.accounts.some((row) => row.number === v.agent.trim()) && `${v.agent.trim()} is already used by another account.`,
  !v.greeting.trim() && "Write the greeting.", !v.instructions.trim() && "Write the instructions.",
  v.transfers.some((row) => !row.name.trim() || !row.number) && "Give every transfer destination a name and an extension.",
  v.keyFrom === "saved" && !data.keys?.openai?.saved && "Save an OpenAI key in Vodia MCP setup (AI voice agents), or reuse another agent's key.",
].filter(Boolean);
function check() {
  if (step === "setup") {
    const left = data.openaiSetup.status === "todo";
    $("apply").hidden = Boolean(pending); $("apply").disabled = busy; $("apply").textContent = busy ? "Working\u2026" : "Create a voice agent"; $("apply").className = left ? "" : "main";
    $("approve").hidden = !pending?.link; $("approve").className = pending?.link ? "main" : "";
    $("finish").hidden = !pending; $("finish").disabled = busy;
    return;
  }
  $("apply").className = "main";
  const issues = problems();
  $("apply").hidden = step !== "build";
  $("apply").disabled = busy || Boolean(pending) || issues.length > 0;
  $("apply").textContent = busy ? "Working\u2026" : v.exists ? "Update agent" : "Create agent";
  $("approve").hidden = !pending?.link; $("approve").className = pending?.link ? "main" : "";
  $("finish").hidden = !pending; $("finish").disabled = busy;
  if (!busy && !pending && step === "build") { if (issues.length && (v.greeting || v.agent)) say("wait", issues[0]); else if (!issues.length && $("status").className === "status wait") say("", ""); }
}

const planOf = (made, stage, applyTool) => { const plan = payload(made); return { stage, applyTool, changeId: plan.changeId, confirmation: plan.confirmationRequired || plan.requiredConfirmation }; };
const scriptArgs = () => ({ domain: data.domain, agent: v.agent.trim(), name: v.name.trim() || "Voice agent", company: v.company.trim(), company_type: v.companyType, greeting: v.greeting.trim(), ...(v.greetingEs.trim() ? { greeting_es: v.greetingEs.trim() } : {}), transfer_mode: v.transferMode, instructions: v.instructions.trim(), voice: v.voice, model: v.model, transfers: v.transfers.map((row) => ({ name: row.name.trim(), number: row.number })), ...(v.fallback ? { fallback: v.fallback } : {}), fallback_seconds: v.fallbackSeconds, details: v.details, ...(v.webhook.trim() ? { webhook: v.webhook.trim() } : {}), key_from: v.keyFrom, reason: `${v.exists ? "Updated" : "Created"} with the voice agent builder card` });

async function finish() {
  busy = true; check();
  try {
    const done = await app.callServerTool({ name: pending.applyTool, arguments: { change_id: pending.changeId, confirmation: pending.confirmation } });
    const out = textOf(done);
    if (/NOT DONE YET/.test(out)) { pending.link = (/https?:\/\/\S+\/approve#\S+/.exec(out) || [])[0] || pending.link; say("wait", "Waiting for approval. Approve it on the Vodia MCP page, then press \u201cI approved it\u201d."); return; }
    if (done.isError) { say("bad", out || "The change did not go through."); pending = null; return; }
    if (pending.stage === "account") { pending = null; busy = false; v.exists = true; data.agents.push({ number: v.agent.trim(), name: v.name.trim(), type: "ivrnodes" }); return await planScript(); }
if (pending.stage === "route") {
      const note = (payload(done).rows || []).map((row) => row.note).filter(Boolean).join(" ") || (/webhook/i.test(out) ? (/(OpenAI sent[^\n]*|The sample call[^\n]*)/.exec(out) || [])[0] : "");
      pending = null; await checkRoute(); busy = false; draw(); say(data.openaiSetup?.status === "todo" ? "wait" : "good", `Done. ${note || data.openaiSetup?.summary || ""}`); return;
    }
    say("good", `Done: voice agent ${v.agent.trim()} (${v.name.trim()}) is set up. ${data.openaiSetup?.status === "todo" || data.openaiRoute?.status === "problem" ? "Callers can't reach it yet: finish the steps under AI provider." : `Call ${v.agent.trim()} to try it.`}${outcome}`);
    try { await app.updateModelContext({ content: [{ type: "text", text: `The person set up voice agent ${v.agent.trim()} "${v.name.trim()}" on ${data.domain} with the voice agent builder card. It is saved. Transfers: ${v.transfers.map((r) => `${r.name} -> ${r.number}`).join(", ") || "none"}.` }] }); } catch {}
    pending = null;
  } catch (error) { say("bad", String(error?.message || error)); } finally { busy = false; check(); }
}
async function planScript() {
  busy = true; check();
  try {
    const made = await app.callServerTool({ name: data.apply.planTool, arguments: scriptArgs() });
    if (made.isError) { say("bad", textOf(made) || "The agent could not be planned."); return; }
    pending = planOf(made, "script", data.apply.applyTool);
    const tested = payload(made), passed = (tested.testCalls || []).filter((row) => row.ok).length, offline = tested.phonesOffline || [];
    outcome = `${tested.testCalls ? ` ${passed} of ${tested.testCalls.length} test calls passed.` : ""}${offline.length ? ` No phone is registered right now on ${offline.join(", ")}.` : ""}`;
    if (!pending.changeId || !pending.confirmation) { say("bad", "The plan came back without an id. Nothing was changed."); pending = null; return; }
    say("wait", "Saving the agent's script\u2026");
  } catch (error) { say("bad", String(error?.message || error)); pending = null; } finally { busy = false; check(); }
  if (pending) await finish();
}
async function create() {
  if (v.exists) return planScript();
  busy = true; say("", ""); check();
  try {
    const operations = [{ action: "create", type: "ivrnodes", accounts: v.agent.trim() }, ...(v.name.trim() ? [{ action: "update", account: v.agent.trim(), changes: { display_name: v.name.trim() } }] : [])];
    const batch = await app.callServerTool({ name: data.apply.batchPlanTool, arguments: { domain: data.domain, operations, reason: "New voice agent from the voice agent builder card" } });
    if (batch.isError) { say("bad", textOf(batch) || "The voice agent account could not be planned."); return; }
    pending = planOf(batch, "account", data.apply.batchApplyTool);
    if (!pending.changeId || !pending.confirmation) { say("bad", "The plan came back without an id. Nothing was changed."); pending = null; return; }
    say("wait", `Creating voice agent ${v.agent.trim()} first.`);
  } catch (error) { say("bad", String(error?.message || error)); pending = null; } finally { busy = false; check(); }
  if (pending) await finish();
}
$("apply").addEventListener("click", () => step === "setup" ? openBuilder() : create());
$("finish").addEventListener("click", finish);
$("approve").addEventListener("click", () => pending?.link && app.openLink({ url: pending.link }).catch(() => {}));
$("back").addEventListener("click", () => { step = "template"; draw(); });

app.ontoolresult = (result) => {
  const d = payload(result);
  if (d?.openaiSetup && !d.templates) { data = { ...d, apply: { applyTool: "apply_vodia_change" } }; pending = null; step = "setup"; document.querySelector("h1").textContent = "Set up OpenAI"; $("where").textContent = d.domain; say("", ""); draw(); return; }
  document.querySelector("h1").textContent = "Voice agent builder";
  if (!d?.templates) { say("bad", textOf(result) || "Nothing to show."); return; }
  data = d; pending = null; $("where").textContent = d.domain;
  const p = d.prefill || {}, e = d.editing?.settings || {};
  Object.assign(v, {
    agent: d.editing?.agent || p.agent || d.suggestedNumber, name: p.name || e.name || "", company: p.company || e.company || "", companyType: p.company_type || e.companyType || "",
    greeting: p.greeting || e.greeting || "", greetingEs: p.greeting_es || e.greetingEs || "", transferMode: e.transferMode || "direct", instructions: p.instructions || e.instructions || "", voice: p.voice || e.voice || "marin", model: e.model || "gpt-realtime-2.1",
    transfers: (p.transfers || e.transfers || []).map((row) => ({ ...row })), fallback: p.fallback || e.fallback || "", fallbackSeconds: Math.min(e.fallbackSeconds || 10, 12),
    details: p.details || e.details || [], webhook: e.webhook || "", keyFrom: d.keys?.openai?.saved ? "saved" : (d.keyFromAgents[0] || "saved"),
  });
  step = d.editing || p.greeting || p.company_type ? "build" : "template";
  if (step === "build" && p.company_type && !p.greeting && !e.greeting) usePreset(p.company_type);
  say("", ""); draw();
};
app.onhostcontextchanged = (context) => theme(context);
app.connect().then(() => theme(app.getHostContext())).catch((error) => say("bad", `Could not connect to the app: ${error?.message || error}`));
