// Vodia phone diagnosis card (MCP App): where the problem is on the path phone -> customer network ->
// internet -> PBX -> carrier, the findings with their proof, and a button to capture the next call.
// Build: node scripts/build-setting-card.mjs
import { App } from "@modelcontextprotocol/ext-apps";

const $ = (id) => document.getElementById(id);
const app = new App({ name: "Vodia Phone Diagnosis", version: "1.0.0" }, {}, { autoResize: true });
let data = null, busy = false, pending = null;
const payload = (result) => { const sc = result?.structuredContent; return sc && typeof sc === "object" ? (sc.data && typeof sc.data === "object" ? sc.data : sc) : {}; };
const textOf = (result) => (result?.content || []).map((item) => item?.text || "").join("\n");
const el = (tag, props = {}, ...kids) => { const node = Object.assign(document.createElement(tag), props); for (const kid of kids.flat(Infinity)) if (kid !== null && kid !== undefined && kid !== false) node.append(kid); return node; };
const theme = (context) => { const mode = context?.theme; if (mode === "dark" || mode === "light") document.documentElement.dataset.theme = mode; };
const say = (kind, message) => { $("status").className = `status ${kind}`; $("status").textContent = message; $("status").hidden = !message; };
const SYMPTOMS = [["one_way_audio", "One-way audio"], ["bad_quality", "Bad audio"], ["dropped_calls", "Dropped calls"], ["registration_drops", "Registration drops"], ["other", "Not sure"]];

function path() {
  const max = Math.max(1, ...Object.values(data.scores));
  return el("div", { className: "path" }, data.segments.map((seg, index) => {
    const score = data.scores[seg.id] || 0, hit = seg.id === data.verdict;
    return [index ? el("div", { className: "wire" }) : null,
      el("div", { className: `node ${hit ? "hit" : score ? "some" : ""}`, title: `${score} point${score === 1 ? "" : "s"} of evidence` },
        el("div", { className: "dot" }), el("div", { className: "nm" }, seg.name), el("div", { className: "bar" }, el("span", { style: `width:${Math.round((score / max) * 100)}%` })))];
  }));
}
// The comparison that proves it: this phone next to the others.
const GROUPS = [["phone", "This phone"], ["site", "Others, same location"], ["elsewhere", "Other locations"], ["carrier", "Carrier lines"]];
const num = (value, unit = "") => (value === null || value === undefined ? "\u2013" : `${value}${unit}`);
const table = (first, rows) => el("div", { className: "scroll" }, el("table", {}, el("tr", {}, [first, "Bad calls", "MOS", "Lost", "Jitter", "Delay"].map((name) => el("th", { scope: "col" }, name))),
  rows.map(([name, row, open]) => el("tr", { className: row.state }, el("td", {}, open ? link(name, open) : name), el("td", {}, `${row.bad} of ${row.calls}`), el("td", {}, num(row.mos)), el("td", {}, num(row.lossPct, "%")), el("td", {}, num(row.jitterMs, " ms")), el("td", {}, num(row.rttMs, " ms"))))));
function link(name, open) { const b = el("button", { type: "button", className: "link", disabled: busy }, name); b.addEventListener("click", open); return b; }
const steps = (list) => (list?.length ? el("div", { className: "more" }, el("h2", {}, "How to prove it"), el("ol", {}, list.map((text) => el("li", {}, text)))) : null);
function drawTenant() {
  $("where").textContent = `Every phone that made calls lately on ${data.domain}`;
  $("body").replaceChildren(
    el("div", { className: `verdict ${data.where}` }, el("div", { className: "big" }, data.headline), el("div", { className: "conf" }, `${data.checked} calls checked, ${data.badCalls} sounded bad.${data.sure === "none" ? "" : ` How sure: ${data.sure}.`}`)),
    ...[data.phones.length ? el("div", {}, el("h2", {}, "Phones, worst first"), table("Phone", data.phones.slice(0, 8).map((row) => [row.person ? `${row.name} ${row.person}` : row.name, row, () => rerun("bad_quality", row.name)]))) : null,
      data.trunks.length ? el("div", {}, el("h2", {}, "Carrier lines"), table("Line", data.trunks.slice(0, 5).map((row) => [row.name, row]))) : null, steps(data.steps)].filter(Boolean));
  for (const id of ["capture", "approve", "finish"]) $(id).hidden = true;
}
function draw() {
  if (data.phones) return drawTenant();
  $("where").textContent = `Extension ${data.extension} on ${data.domain}`;
  const seg = el("div", { className: "seg" }, SYMPTOMS.map(([id, name]) => {
    const b = el("button", { type: "button", className: id === data.symptom ? "on" : "", disabled: busy }, name);
    b.addEventListener("click", () => rerun(id));
    return b;
  }));
  $("body").replaceChildren(...[
    seg,
    el("div", { className: `verdict ${data.verdict}` }, el("div", { className: "big" }, data.headline), el("div", { className: "conf" }, data.confidence === "none" ? "" : `Confidence: ${data.confidence}`)),
    path(),
    data.findings.length ? el("div", { className: "list" }, el("h2", {}, "What the PBX shows"), data.findings.map((f) => el("details", { className: "finding", open: f.weight >= 3 },
      el("summary", {}, el("span", { className: `tag t-${f.where.replace(/\s/g, "-")}` }, data.segments.find((s) => s.id === f.where)?.name || f.where), f.headline),
      el("div", { className: "proof" }, el("b", {}, `${f.source}: `), el("code", {}, f.proof)),
      el("div", { className: "fix" }, f.fix)))) : el("p", { className: "muted" }, "Nothing unusual found in the registrations and recent calls."),
    ...[data.sound?.groups.phone.calls ? el("div", {}, el("h2", {}, "Compared with other phones"), table("Calls of", GROUPS.filter(([id]) => data.sound.groups[id].calls).map(([id, name]) => [name, data.sound.groups[id]]))) : null,
      data.sound && data.sound.where === data.verdict ? steps(data.sound.steps) : null].filter(Boolean),
    data.needMore.length ? el("div", { className: "more" }, el("h2", {}, "To be sure"), data.needMore.map((t) => el("p", {}, t))) : null,
    el("p", { className: "muted small" }, `Looked at: ${data.sources.join(", ") || "nothing"}${data.capturedCall ? ` (capture of call ${data.capturedCall})` : ""}. ${data.calls.length} recent calls.`)].filter(Boolean));
  $("capture").hidden = !(data.needMore.some((t) => /capture/i.test(t)) || data.sound?.steps.some((t) => /PCAP/.test(t))) || Boolean(pending);
  $("capture").disabled = busy;
  $("approve").hidden = !pending?.link; $("finish").hidden = !pending;
}
async function rerun(symptom, extension = data.extension) {
  busy = true; draw(); say("", "");
  try {
    const result = await app.callServerTool({ name: "diagnose_phone_problem", arguments: { domain: data.domain, extension, symptom } });
    if (result.isError) say("bad", textOf(result)); else data = payload(result);
  } catch (error) { say("bad", String(error?.message || error)); } finally { busy = false; draw(); }
}
async function finish() {
  busy = true; draw();
  try {
    const done = await app.callServerTool({ name: data.applyTool, arguments: { change_id: pending.changeId, confirmation: pending.confirmation } });
    const out = textOf(done);
    if (/NOT DONE YET/.test(out)) { pending.link = (/https?:\/\/\S+\/approve#\S+/.exec(out) || [])[0] || pending.link; say("wait", "Waiting for approval. Approve it on the Vodia MCP page, then press \u201cI approved it\u201d."); return; }
    if (done.isError) { say("bad", out || "Capture was not turned on."); pending = null; return; }
    pending = null; say("good", `Capture is on for ${data.extension}. Make a test call that shows the problem, then press a symptom above to check again.`);
    try { await app.updateModelContext({ content: [{ type: "text", text: `Packet capture was turned on for extension ${data.extension} on ${data.domain} from the diagnosis card. After the person makes a test call, run diagnose_phone_problem again; remember to turn capture off afterwards.` }] }); } catch {}
  } catch (error) { say("bad", String(error?.message || error)); } finally { busy = false; draw(); }
}
$("capture").addEventListener("click", async () => {
  busy = true; draw();
  try {
    const made = await app.callServerTool({ name: data.captureTool, arguments: { domain: data.domain, extension: data.extension, enabled: true, reason: `Capture a call for the ${data.symptomText.toLowerCase()} diagnosis` } });
    if (made.isError) { say("bad", textOf(made)); return; }
    const plan = payload(made); pending = { changeId: plan.changeId, confirmation: plan.confirmationRequired };
  } catch (error) { say("bad", String(error?.message || error)); return; } finally { busy = false; draw(); }
  await finish();
});
$("finish").addEventListener("click", finish);
$("approve").addEventListener("click", () => pending?.link && app.openLink({ url: pending.link }).catch(() => {}));
app.ontoolresult = (result) => { const d = payload(result); if (!d?.segments && !d?.phones) { say("bad", textOf(result) || "Nothing to show."); return; } data = d; pending = null; say("", ""); draw(); };
app.onhostcontextchanged = (context) => theme(context);
app.connect().then(() => theme(app.getHostContext())).catch((error) => say("bad", `Could not connect to the app: ${error?.message || error}`));
