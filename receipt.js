// The confirmation receipt: after any apply tool finishes, the administrator gets a plain account of
// what was changed, whatever the "Ask me" switches are set to. Every receipt is built from what the
// PBX said afterwards, not from what was planned.
import { approvalInfo } from "./approvals.js";

export const RECEIPT_URI = "ui://vodia/change-receipt/v1/mcp-app.html";
export const receiptMeta = { ui: { resourceUri: RECEIPT_URI }, "ui/resourceUri": RECEIPT_URI };

const FRIENDLY = { display_name: "Last name", first_name: "First name", email_address: "Email", pcap: "Packet capture", mb_enable: "Voicemail", tz: "Time zone", alias: "Aliases" };
export const friendlyField = (field) => FRIENDLY[field] || String(field).replace(/_/g, " ");
const show = (value) => value === null || value === undefined || value === "" ? "(empty)" : typeof value === "object" ? JSON.stringify(value) : String(value);

export function summarize(rows) {
  const count = (status) => rows.filter((row) => row.status === status).length;
  const bad = count("bad"), ok = count("ok"), unchecked = count("unchecked"), skipped = count("skipped");
  const outcome = bad ? (ok || unchecked ? "partial" : "failed") : unchecked || skipped ? "unchecked" : "done";
  const headline = outcome === "done" ? `Done. All ${rows.length} item${rows.length === 1 ? "" : "s"} checked on the PBX.`
    : outcome === "failed" ? "Nothing was kept. The PBX did not keep the change."
    : outcome === "partial" ? `Part of it went through. ${bad} of ${rows.length} did not.`
    : skipped && !unchecked ? `Done, with ${skipped} skipped.`
    : "Done, but part of it could not be checked afterwards.";
  return { outcome, headline, counts: { ok, bad, unchecked, skipped } };
}

// Free mode: one line, no card. "Deleted 3 accounts (7101, 7102, 7103) on acme.example.com. Snapshot saved. Undo in History."
export function oneLine(receipt) {
  const ok = receipt.rows.filter((row) => row.status === "ok" || row.status === "unchecked"), bad = receipt.rows.filter((row) => row.status === "bad");
  const names = ok.map((row) => String(row.label).replace(/^Account /, ""));
  const what = receipt.title === "Deleted accounts" ? `Deleted ${ok.length} account${ok.length === 1 ? "" : "s"}${names.length && names.length <= 12 ? ` (${names.join(", ")})` : ""}` : `${receipt.title}: ${receipt.headline}`;
  const parts = [`${what}${receipt.tenant ? ` on ${receipt.tenant}` : ""}.`];
  if (bad.length) parts.push(`${bad.length} did not go through: ${bad.map((row) => row.label).join(", ")}.`);
  if (receipt.snapshot?.id) parts.push(`Snapshot ${receipt.snapshot.id} saved. Undo with restore_snapshot or in History.`);
  return parts.join(" ");
}
// One line per row, for AI apps that do not draw the card.
export function receiptLines(receipt) {
  if (receipt.quiet) return `RECEIPT (free mode, no card; end your reply with this line, as written): ${oneLine(receipt)}`;
  const mark = { ok: "OK", bad: "NOT KEPT", unchecked: "not checked", skipped: "skipped" };
  const lines = [`CONFIRMATION FOR THE ADMINISTRATOR (tell them this, in these words): ${receipt.headline}`, `${receipt.title} on ${receipt.tenant || "the system"}.`];
  for (const row of receipt.rows) {
    const change = row.before !== undefined || row.after !== undefined ? `: ${show(row.before)} -> ${show(row.after)}` : "";
    lines.push(`- ${row.label}${change} [${mark[row.status] || row.status}]${row.note ? ` ${row.note}` : ""}`);
  }
  const a = receipt.approval;
  if (a) lines.push(a.asked ? `Approved by ${a.approvedBy || "an administrator"}${a.at ? ` at ${a.at}` : ""}.` : "Done without asking: the setup page lets this kind of change run without an approval link. It is logged.");
  if (receipt.changeId) lines.push(`Change ID ${receipt.changeId}. get_change_history shows every step.`);
  return lines.join("\n");
}

// Adds the receipt to a successful apply result. A failed apply gets none: nothing was confirmed.
export function withReceipt(result, parts) {
  if (!result || result.isError || !result.structuredContent) return result;
  const rows = parts.rows || [];
  const approval = approvalInfo();
  const receipt = { title: parts.title, tenant: parts.tenant || null, changeId: parts.changeId || null, reason: parts.reason || null, at: new Date().toISOString(), approval, rows, ...summarize(rows), ...(parts.snapshot ? { snapshot: parts.snapshot } : {}), ...(approval?.freeMode ? { quiet: true } : {}) };
  const data = result.structuredContent.data = { ...(result.structuredContent.data || {}), receipt };
  result.content = [
    { type: "text", text: `${result.content?.[0]?.text || ""}\n\n${receiptLines(receipt)}`.trim() },
    { type: "text", text: JSON.stringify({ data, meta: result.structuredContent.meta }, null, 2) },
  ];
  result._meta = { ...(result._meta || {}), ...receiptMeta };
  return result;
}

// A read-only report for the same card: status checks and lists. Same look as the receipt, but the words are
// about what was found, not what was kept. It sits in meta.receipt so the tool's data keeps its own shape.
export function reportLines(report) {
  if (report.quiet) return `REPORT (free mode, no card; end your reply with this line, as written): ${report.title}: ${report.headline}`;
  const mark = { ok: "OK", bad: "PROBLEM", unchecked: "check" };
  const lines = [`REPORT FOR THE ADMINISTRATOR (tell them this, in these words): ${report.headline}`, `${report.title}${report.tenant ? ` on ${report.tenant}` : ""}.`];
  for (const row of report.rows.slice(0, 25)) lines.push(`- ${row.label} [${mark[row.status] || row.status}]${row.note ? ` ${row.note}` : ""}`);
  if (report.rows.length > 25) lines.push(`- and ${report.rows.length - 25} more (see the card)`);
  return lines.join("\n");
}

export function withReport(result, parts) {
  if (!result || result.isError || !result.structuredContent) return result;
  const rows = parts.rows || [];
  const bad = rows.filter((row) => row.status === "bad").length, unchecked = rows.filter((row) => row.status === "unchecked").length;
  const outcome = parts.outcome || (bad ? "failed" : unchecked || !rows.length ? "unchecked" : "done");
  const report = { kind: "report", title: parts.title, tenant: parts.tenant || null, at: new Date().toISOString(), rows, outcome, headline: parts.headline, counts: { ok: rows.length - bad - unchecked, bad, unchecked, skipped: 0 }, ...(approvalInfo()?.freeMode ? { quiet: true } : {}) };
  result.structuredContent.meta = { ...(result.structuredContent.meta || {}), receipt: report };
  result.content = [
    { type: "text", text: `${result.content?.[0]?.text || ""}\n\n${reportLines(report)}`.trim() },
    { type: "text", text: JSON.stringify(result.structuredContent, null, 2) },
  ];
  result._meta = { ...(result._meta || {}), ...receiptMeta };
  return result;
}

const age = (seconds) => { const s = Number(seconds); if (!Number.isFinite(s) || s < 0) return ""; return s < 90 ? `${Math.round(s)} s` : s < 5400 ? `${Math.round(s / 60)} min` : s < 129600 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 86400)} days`; }

// list_registrations -> a report of who is registered and from what.
export function registrationsReport(domain, data) {
  const list = Array.isArray(data) ? data : [];
  const rows = list.map((reg) => ({ label: `Extension ${reg.user ?? "?"}`, status: "ok", note: [reg.ua, reg.adr, reg.duration !== undefined ? `registered ${age(reg.duration)}` : ""].filter(Boolean).join(" \u00b7 ") }));
  return { title: "Registrations", tenant: domain, rows, headline: rows.length ? `${rows.length} registration${rows.length === 1 ? "" : "s"} on ${domain}.` : `Nothing is registered on ${domain}.`, ...(rows.length ? {} : { outcome: "unchecked" }) };
}

// get_mac_provisioning_history -> did the phone ever fetch its settings from this tenant?
export function provisioningReport(domain, mac, data) {
  const history = Array.isArray(data?.history) ? data.history : [], pairing = Number(data?.pairing) || 0;
  const rows = [
    { label: "Settings downloads", status: history.length ? "ok" : "unchecked", note: history.length ? `${history.length} generated file${history.length === 1 ? "" : "s"}` : "None yet: the phone has not fetched its settings from this tenant." },
    { label: "Pairing count", status: "ok", note: String(pairing) },
  ];
  return { title: "Phone provisioning", tenant: domain, rows, headline: history.length ? `Phone ${mac} has fetched its settings ${history.length} time${history.length === 1 ? "" : "s"}.` : `Phone ${mac} has not fetched its settings yet.`, ...(history.length ? {} : { outcome: "unchecked" }) };
}

// The default report for any read result: a list becomes one row per item, an object one row per field.
// Secrets never get a row. It is a plain, honest view of what the PBX returned, not a guess at what it means.
const SECRET = /pass|secret|token|key|pin$|auth|credential|cookie/i;
const humanize = (key) => String(key).replace(/[_-]+/g, " ").replace(/^./, (c) => c.toUpperCase());
const isScalar = (v) => v === null || ["string", "number", "boolean"].includes(typeof v);
const short = (v) => { const t = String(v); return t.length > 90 ? `${t.slice(0, 87)}...` : t; };
const LABELS = ["name", "display_name", "user", "extension", "alias", "title", "number", "id"];
const first = (v) => Array.isArray(v) ? v[0] : v;

function itemRow(item, index) {
  if (isScalar(item)) return { label: short(item ?? "(empty)"), status: "ok" };
  if (Array.isArray(item)) return { label: `Item ${index + 1}`, status: "ok", note: `${item.length} entries` };
  const key = LABELS.find((k) => isScalar(first(item[k])) && first(item[k]) !== "" && first(item[k]) !== undefined && first(item[k]) !== null);
  const label = key ? short(first(item[key])) : `Item ${index + 1}`;
  const parts = Object.entries(item).filter(([k, v]) => k !== key && !SECRET.test(k) && isScalar(v) && v !== "" && v !== null).slice(0, 4).map(([k, v]) => `${humanize(k)}: ${short(v)}`);
  return { label, status: "ok", ...(parts.length ? { note: parts.join(" \u00b7 ") } : {}) };
}

// The PBX answers some lists as a numbered object, { "1": {...}, "89": {...} }. That is a list too: each row is
// named after the item itself, and only falls back to its number when the item has no name.
export function numberedRows(data) {
  if (!data || typeof data !== "object" || Array.isArray(data)) return null;
  const entries = Object.entries(data);
  if (!entries.length || !entries.every(([k, v]) => /^\d+$/.test(k) && v && typeof v === "object" && !Array.isArray(v))) return null;
  return entries.map(([k, v]) => (LABELS.some((name) => { const value = first(v[name]); return isScalar(value) && value !== "" && value !== null; }) ? v : { id: k, ...v, ...(v.id ? {} : { id: k }) }));
}

// list_domains -> each tenant by the name people know it by, with its address below.
export function tenantsReport(data) {
  const list = numberedRows(data) || (Array.isArray(data) ? data : []);
  const rows = list.slice(0, 50).map((item) => {
    const address = String(first(item?.name) ?? item ?? ""), display = String(item?.display || "").trim(), label = display || address || "Unnamed tenant";
    const others = (Array.isArray(item?.alias) ? item.alias : []).map(String).filter((alias) => alias && alias !== address);
    return { label: short(label), status: "ok", ...(address && address !== label || others.length ? { note: short([address !== label ? address : "", others.length ? `also ${others.join(", ")}` : ""].filter(Boolean).join(" \u00b7 ")) } : {}) };
  });
  if (list.length > rows.length) rows.push({ label: `${list.length - rows.length} more`, status: "unchecked", note: "Ask for one by name to see it." });
  return { title: "Tenants", tenant: null, rows, headline: list.length ? `${list.length} tenant${list.length === 1 ? "" : "s"} on this PBX.` : "No tenants found.", ...(list.length ? { outcome: "done" } : { outcome: "unchecked" }) };
}

export function genericReport(title, tenant, data) {
  data = numberedRows(data) || data;
  if (data && data.truncated) return { title, tenant, headline: "The answer is too large to show here. Ask for a smaller range.", rows: [{ label: "Too large", status: "unchecked", note: "Narrow the question or use a page." }], outcome: "unchecked" };
  if (Array.isArray(data)) {
    const shown = data.slice(0, 50), rows = shown.map(itemRow);
    if (data.length > shown.length) rows.push({ label: `${data.length - shown.length} more`, status: "unchecked", note: "Ask for a narrower list to see them." });
    return { title, tenant, rows, headline: data.length ? `${title}: ${data.length} found.` : `${title}: nothing found.`, ...(data.length ? {} : { outcome: "unchecked" }) };
  }
  if (data && typeof data === "object") {
    const rows = Object.entries(data).filter(([k]) => !SECRET.test(k)).slice(0, 30).map(([k, v]) => ({ label: humanize(k), status: "ok", note: isScalar(v) ? (v === "" || v === null ? "(empty)" : short(v)) : Array.isArray(v) ? `${v.length} item${v.length === 1 ? "" : "s"}` : `${Object.keys(v).length} field${Object.keys(v).length === 1 ? "" : "s"}` }));
    return { title, tenant, rows, headline: rows.length ? `${title}.` : `${title}: nothing returned.`, ...(rows.length ? {} : { outcome: "unchecked" }) };
  }
  return { title, tenant, rows: [{ label: title, status: "ok", note: data === undefined || data === null || data === "" ? "(empty)" : short(data) }], headline: `${title}.` };
}
