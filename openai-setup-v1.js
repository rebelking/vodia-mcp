// Everything a tenant needs before a voice agent can talk through OpenAI, as one checklist:
// key, webhook, webhook address on the PBX, trunk, dial plan. The parts on OpenAI's side are read
// (and the webhook is made) with the key saved on the setup page. The key is only ever sent to OpenAI
// and is never part of an answer, and neither is the webhook's signing secret.
import { createHash } from "node:crypto";
import { liveCheck } from "./certs-v1.js";

export const CALL_EVENT = "realtime.call.incoming";
export const WEBHOOK_PAGE = "https://platform.openai.com/settings/project/webhooks";
const PROJECT = /^proj_[A-Za-z0-9]{8,64}$/;
const apiBase = () => {
  const other = String(process.env.VODIA_MCP_OPENAI_API || "").trim(); // for tests, on this machine only
  return /^http:\/\/127\.0\.0\.1:\d+\/v1$/.test(other) ? other : "https://api.openai.com/v1";
};
export const keyMark = (key) => createHash("sha256").update(String(key)).digest("hex");

// One call to OpenAI. Never throws and never repeats the key; "status 0" means OpenAI could not be reached.
export async function askOpenAi(key, method, path, body) {
  try {
    const reply = await fetch(apiBase() + path, { method, redirect: "error", headers: { authorization: `Bearer ${key}`, ...(body ? { "content-type": "application/json" } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}), signal: AbortSignal.timeout(12_000) });
    const text = await reply.text(); let data = null; try { data = JSON.parse(text); } catch {}
    const project = String(reply.headers.get("openai-project") || "").trim();
    const why = String(data?.error?.message || "").split(key).join("[key]").replace(/sk-[A-Za-z0-9_*-]+/g, "[key]").slice(0, 200);
    return { status: reply.status, ok: reply.ok, data, why, project: PROJECT.test(project) ? project : null };
  } catch (error) { return { status: 0, ok: false, data: null, project: null, why: error?.name === "TimeoutError" ? "OpenAI did not answer in time" : "OpenAI could not be reached from this server" }; }
}

// The key inside one agent's own script, which can be another one than the key saved on the setup page.
export async function checkAgentKey(key, model) {
  if (!key || !/^sk-[A-Za-z0-9_-]{20,}$/.test(key)) return { status: "unknown", text: "No OpenAI key could be found in the script, so it was not checked." };
  const seen = await askOpenAi(key, "GET", `/models/${encodeURIComponent(model)}`);
  if (seen.ok) return { status: "ok", text: `The OpenAI key in this agent's script works and can use ${model}. Credit can't be checked here.` };
  if (seen.status === 401) return { status: "refused", text: "OpenAI REFUSES THE KEY in this agent's script, so the AI can't answer. Save a new key on the setup page, then save this agent again." };
  if (seen.status === 404) return { status: "refused", text: `The key in this agent's script works, but its OpenAI project can't use ${model}, so the AI can't answer.` };
  return { status: "unknown", text: `The key in this agent's script could not be checked${seen.why ? ` (${seen.why})` : ""}.` };
}

export async function readWebhooks(key) {
  const rows = []; let after = "";
  for (let page = 0; page < 10; page += 1) {
    const got = await askOpenAi(key, "GET", `/webhook_endpoints?limit=100${after ? `&after=${encodeURIComponent(after)}` : ""}`);
    if (!got.ok || !Array.isArray(got.data?.data)) return { ok: false, status: got.status, why: got.why, rows: [] };
    rows.push(...got.data.data);
    const last = got.data.data.at(-1)?.id;
    if (!got.data.has_more || !last) return { ok: true, rows };
    after = last;
  }
  return { ok: false, status: 0, why: "the project has too many webhooks to read", rows: [] };
}
const sameAddress = (a, b) => { try { const x = new URL(a), y = new URL(b); return x.protocol === y.protocol && x.host === y.host && x.pathname.replace(/\/+$/, "") === y.pathname.replace(/\/+$/, ""); } catch { return false; } };
export function findWebhook(rows, url) {
  const mine = rows.filter((row) => sameAddress(row.url, url)), hears = (row) => (row.event_types || []).includes(CALL_EVENT);
  return { hook: mine.find(hears) || mine[0] || null, ready: mine.some(hears), others: rows.filter((row) => !sameAddress(row.url, url) && hears(row)).length };
}

export const isPublicName = (domain) => /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(String(domain)) && !/\.(?:local|lan|internal|localdomain|home|test|invalid)$/i.test(String(domain));
// Whether OpenAI can open the tenant's address: its DNS name and the certificate it serves, seen from this server.
export async function reachOf(domain) {
  if (!isPublicName(domain)) return null;
  if (apiBase().startsWith("http://127.")) return (await (await fetch(`${apiBase()}/reach`)).json()); // tests
  return liveCheck(domain);
}
export const noDns = (reach) => Boolean(reach && !reach.reached && /has no DNS record/.test((reach.problems || [])[0] || ""));
export const webhookAddress = (domain, dial = "openai") => `https://${String(domain).toLowerCase()}/${dial}`;
export const webhookName = (domain) => `Vodia PBX ${domain}`.slice(0, 256);

// Makes the webhook, or adds the call event to the one already on this address. Then OpenAI sends a sample
// event, so the PBX's real answer is known. Returns no secret.
export async function setUpWebhook(key, { url, name }) {
  const before = await readWebhooks(key);
  if (!before.ok) throw new Error(`OpenAI did not let this server read the project's webhooks${before.why ? `: ${before.why}` : ""}. Nothing was changed.`);
  const found = findWebhook(before.rows, url);
  let id = found.hook?.id, did = "already there";
  if (!found.ready) {
    const made = found.hook ? await askOpenAi(key, "POST", `/webhook_endpoints/${encodeURIComponent(id)}`, { event_types: [...new Set([...(found.hook.event_types || []), CALL_EVENT])] })
      : await askOpenAi(key, "POST", "/webhook_endpoints", { name, url, event_types: [CALL_EVENT] });
    if (!made.ok && made.status) throw new Error(`OpenAI did not accept the webhook (HTTP ${made.status})${made.why ? `: ${made.why}` : ""}. Make it by hand at ${WEBHOOK_PAGE} with the address ${url} and the event ${CALL_EVENT}.`);
    // Read back, also when the connection was lost: the webhook may be there, and a second one would answer every call twice.
    const after = findWebhook((await readWebhooks(key)).rows, url);
    if (!after.ready) throw new Error(`The webhook is not in OpenAI's list afterwards${made.why ? ` (${made.why})` : ""}. Check ${WEBHOOK_PAGE} before trying again.`);
    id = after.hook.id; did = found.hook ? "call event added" : "created";
  }
  const sample = await askOpenAi(key, "POST", `/webhook_endpoints/${encodeURIComponent(id)}/test`, { event_type: CALL_EVENT });
  const answered = sample.ok ? Number(sample.data?.status_code) || 0 : 0;
  return { did, answered, reach: answered >= 200 && answered < 300 ? "ok" : answered ? "answered" : "unknown", note: sampleNote(answered, sample) };
}
function sampleNote(answered, sample) {
  if (answered >= 200 && answered < 300) return `OpenAI sent a sample call message and the PBX accepted it (HTTP ${answered}).`;
  if (answered) return `OpenAI sent a sample call message and the PBX answered HTTP ${answered}. The PBX can be reached, but it did not accept the sample. That can be because the sample is not a real call; a real test call decides.`;
  return `The sample call message could not be checked${sample.why ? ` (${sample.why})` : ""}. If agents don't answer, check that the tenant's address opens from the internet with a valid certificate.`;
}

const trunkProject = (trunk) => { for (const name of ["reg_user", "username", "user", "hru", "contact_hdr", "ht"]) { const hit = /proj_[A-Za-z0-9]{8,64}/.exec(String(trunk?.[name] || "")); if (hit) return hit[0]; } return null; };

// key: the saved key or null. route: from checkOpenAiRoute. trunk: the OpenAI trunk's settings, or null. prefix: the
// tenant's openai_prefix, or null when it could not be read. reach: from reachOf. empty: voice agents that do nothing yet.
// switchOn: whether "Sensitive settings" is on, which several fixes need. Changes nothing.
export async function openAiSetup({ domain, key, keyOwn = false, model, route, trunk, prefix, setupPage, reach = null, empty = [], switchOn = true, writing = false, dns = null }) {
  const steps = [], add = (id, title, status, text, more = {}) => steps.push({ id, title, status, text, ...more });
  const dial = "openai", url = webhookAddress(domain, dial);
  const [seen, hooks] = key ? await Promise.all([askOpenAi(key, "GET", `/models/${encodeURIComponent(model)}`), readWebhooks(key)]) : [null, null];
  const project = seen?.project || null;

  const page = setupPage ? { link: setupPage } : {};
  if (!key) add("key", "OpenAI key", "todo", "No OpenAI key is saved. Make one in the customer's OpenAI project, then save it on the Vodia MCP setup page under AI voice agents. Never paste it in the chat.", { ...page, linkLabel: "Open the setup page" });
  else if (seen.status === 401) add("key", "OpenAI key", "todo", "OpenAI refuses the saved key. It may have been deleted. Save a new one on the setup page. Each agent keeps the key it was made with in its own script, so agents that exist may still answer: test_voice_agent checks the key of one agent.", { ...page, linkLabel: "Open the setup page" });
  else if (seen.status === 404) add("key", "OpenAI key", "todo", `The key works, but its OpenAI project can't use ${model}. Allow that model in the project's limits, or use a key from another project.`);
  else if (seen.ok) add("key", "OpenAI key", "ok", `The ${keyOwn ? "key saved for this tenant" : "shared key"} works and can use ${model}. Credit can't be checked here: without credit on the OpenAI account, calls go to the fallback.`);
  else add("key", "OpenAI key", "unknown", `The key could not be checked${seen.why ? ` (${seen.why})` : ""}. A key with limited permissions may still work for calls.`);

  const unnamed = noDns(reach);
  if (reach) {
    const wrong = (reach.problems || [])[0] || "";
    if (unnamed) add("name", "Tenant address on the internet", "todo", `${domain} has no DNS record, so OpenAI can't tell the PBX about calls. ${dns?.covers ? "Cloudflare is connected, so the record can be made here. The certificate comes after it." : `${dns?.connected ? `The connected Cloudflare domain is ${dns.zone}, which doesn't cover this name.` : "If the domain is in Cloudflare, connect it on the setup page and the record can be made here."} Or add an A record for ${domain} that points to the PBX's public address where its DNS is managed.`}`,
      dns?.covers ? { fixLabel: "Create the DNS record", fix: { tool: "cloudflare_plan_create_dns_record", arguments: { name: domain, comment: `Vodia tenant ${domain}`, reason: "OpenAI must be able to reach this tenant" } } } : dns?.connected ? {} : { ...page, linkLabel: "Connect Cloudflare" });
    else if (!reach.reached) add("name", "Tenant address on the internet", "unknown", `${domain} has a DNS record, but this server could not open it (${wrong}). OpenAI needs it on port 443.`);
    else if (reach.status === "fail") add("name", "Tenant address on the internet", "todo", `${domain} opens, but its certificate is not good: ${wrong}. OpenAI only sends calls to an address with a valid certificate.${dns?.covers ? " Cloudflare is connected, so one can be made here." : ""}`, dns?.covers ? { fixLabel: "Get a certificate", fix: { tool: "plan_tenant_certificate", arguments: { domain } } } : { ...page, linkLabel: "Add a certificate by hand" });
    else add("name", "Tenant address on the internet", "ok", `${domain} opens with a valid certificate.${(reach.warnings || [])[0] ? ` Note: ${reach.warnings[0]}.` : ""}`);
  }

  const byHand = { address: url, event: CALL_EVENT, page: WEBHOOK_PAGE };
  if (!isPublicName(domain)) add("webhook", "OpenAI webhook", "todo", `OpenAI must reach this tenant over the internet, and "${domain}" is not a public name. Give the tenant a public DNS name with a certificate first.`);
  else if (!key || seen.status === 401) add("webhook", "OpenAI webhook", "waiting", "Comes after the key: OpenAI tells the PBX about each call through it.", { byHand });
  else if (!hooks.ok) add("webhook", "OpenAI webhook", "unknown", `The saved key can't read the project's webhooks${hooks.why ? ` (${hooks.why})` : ""}. Make it by hand, or check that it is there.`, { byHand });
  else {
    const found = findWebhook(hooks.rows, url);
    const shared = found.others ? ` ${found.others} other address${found.others === 1 ? " also gets" : "es also get"} this project's calls. Use a separate OpenAI project for each customer.` : "";
    if (!found.ready && unnamed) add("webhook", "OpenAI webhook", "waiting", "Comes after the DNS record: OpenAI can't use an address that doesn't exist.", { byHand });
    else if (found.ready) add("webhook", "OpenAI webhook", "ok", `OpenAI sends calls to ${url}.${shared}`);
    else add("webhook", "OpenAI webhook", "todo", `${found.hook ? `The webhook for ${url} doesn't listen for calls.` : `OpenAI has no webhook for ${url}, so the PBX never hears about the call.`}${shared}`, { fixLabel: found.hook ? "Add the call event" : "Create the webhook", fix: { tool: "plan_openai_webhook", arguments: { domain } }, byHand });
  }

  const names = String(prefix || "").trim().split(/[\s,]+/).filter(Boolean);
  const setPrefix = (label) => ({ fixLabel: label, fix: { tool: "plan_update_tenant_settings", arguments: { domain, changes: { openai_prefix: [...names, dial].join(" ") }, reason: `Let OpenAI's call messages in at ${url}` } } });
  if (prefix === null || prefix === undefined) add("address", "Webhook address on the PBX", "unknown", "The tenant's setting \"URL Prefix for Incoming AI Webhooks\" could not be read.");
  else if (names.some((name) => name.replace(/^\/+|\/+$/g, "").toLowerCase() === dial)) add("address", "Webhook address on the PBX", "ok", `The PBX listens on /${dial}.`);
  else if (names.length) add("address", "Webhook address on the PBX", "todo", `The PBX listens on ${names.map((name) => `/${name}`).join(", ")}, not on /${dial}.`, setPrefix(`Add /${dial}`));
  else add("address", "Webhook address on the PBX", "unknown", `"URL Prefix for Incoming AI Webhooks" is empty. If agents already answer on this tenant, leave it. On a new tenant, set it to ${dial}, as in Vodia's example.`, setPrefix(`Set it to ${dial}`));

  const problem = (code) => route?.problems?.find((row) => row.code === code);
  const none = problem("no-trunk"), off = problem("trunk-off"), has = trunkProject(trunk);
  if (none) add("trunk", "OpenAI trunk", "todo", `${none.text} It needs the project ID${project ? ", which was read from the key" : ": in OpenAI under Settings, Project, General"}.`, { fixLabel: none.fixLabel, needsProject: true, ...(project ? { project } : {}), fix: { tool: "plan_create_predefined_trunk", arguments: { domain, provider: "OpenAI", ...(project ? { project_id: project } : {}) } } });
  else if (off) add("trunk", "OpenAI trunk", "todo", off.text, { fixLabel: off.fixLabel, fix: off.fix });
  else if (!route?.trunk) add("trunk", "OpenAI trunk", "unknown", "The trunks could not be read.");
  else if (project && has && has !== project) {
    const target = `sip:${project}@sip.api.openai.com;transport=tls`;
    add("trunk", "OpenAI trunk", "todo", `The trunk "${route.trunk.name}" sends calls to another OpenAI project (${has}) than the key's (${project}), so the key can't answer them.`, { fixLabel: "Use the key's project", fix: { tool: "plan_update_sip_trunk", arguments: { domain, trunk_id: route.trunk.id, changes: { reg_user: project, contact_hdr: target, hru: target, ht: target }, reason: "Send calls to the OpenAI project the saved key belongs to" } } });
  } else add("trunk", "OpenAI trunk", "ok", `The trunk "${route.trunk.name}" is on.${!project && has ? ` It uses project ${has}; the key must be from the same project.` : ""}`);

  const rule = route?.problems?.find((row) => ["no-plan", "no-rule", "rule-off", "rule-order", "not-assigned"].includes(row.code));
  if (none) add("dialplan", "Dial plan", "waiting", "Comes after the trunk.");
  else if (rule) add("dialplan", "Dial plan", "todo", rule.text, rule.fix ? { fixLabel: rule.fixLabel, fix: rule.fix } : {});
  else if (!route?.dialPlan) add("dialplan", "Dial plan", "unknown", "The dial plan could not be read.");
  else add("dialplan", "Dial plan", "ok", `"${dial}" goes to OpenAI through dial plan "${route.dialPlan.name}".`);

  if (empty.length) add("agents", "Voice agent scripts", "todo", `${empty.map((row) => `${row.number}${row.name ? ` "${row.name}"` : ""}`).join(", ")} ${empty.length === 1 ? "has" : "have"} no script, so callers reach nothing. Open the voice agent builder with that number and save it again.`);

  // Off is the safe state, so it is only a step while something here still needs it.
  if (!switchOn && (writing || empty.length || steps.some((row) => row.fix?.tool === "plan_update_tenant_settings"))) steps.unshift({ id: "switch", title: "Sensitive settings switch", status: "todo", text: "\"Sensitive settings\" is off on the Vodia MCP setup page. Saving an agent's script and the tenant settings below needs it. A person turns it on there, and can turn it off again afterwards.", ...page, linkLabel: "Open the setup page" });

  const left = steps.filter((row) => row.status === "todo" || row.status === "waiting"), unsure = steps.filter((row) => row.status === "unknown");
  const status = left.length ? "todo" : unsure.length ? "unsure" : "ready";
  const summary = status === "ready" ? "OpenAI is set up for this tenant. Make a real test call to hear it." : status === "unsure" ? `Nothing is missing that can be seen. Not confirmed: ${unsure.map((row) => row.title).join(", ")}. Then make a real test call.` : `${left.length} of ${steps.length} steps left: ${left.map((row) => row.title).join(", ")}.`;
  return { status, summary, webhookUrl: url, steps };
}

export function setupText(setup) {
  const next = setup.steps.find((row) => row.status === "todo");
  return `${setup.summary}${next ? ` Next: ${next.title}. ${next.text}${next.fix ? ` Offer to fix it with ${next.fix.tool}; the arguments are in that step's fix.${next.needsProject && !next.project ? " Ask for the project ID first." : ""}` : ""} One step at a time, then check again.` : ""}`;
}
