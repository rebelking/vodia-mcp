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

// One line per row, for AI apps that do not draw the card.
export function receiptLines(receipt) {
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
  const receipt = { title: parts.title, tenant: parts.tenant || null, changeId: parts.changeId || null, reason: parts.reason || null, at: new Date().toISOString(), approval: approvalInfo(), rows, ...summarize(rows) };
  const data = result.structuredContent.data = { ...(result.structuredContent.data || {}), receipt };
  result.content = [
    { type: "text", text: `${result.content?.[0]?.text || ""}\n\n${receiptLines(receipt)}`.trim() },
    { type: "text", text: JSON.stringify({ data, meta: result.structuredContent.meta }, null, 2) },
  ];
  result._meta = { ...(result._meta || {}), ...receiptMeta };
  return result;
}
