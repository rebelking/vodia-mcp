// Alert log for the PBX trouble watch: did the alert for an outage actually go out, where, and if not, why.
// The watch (watch-v1.js) knows what went down; push-v1.js and email-v1.js send the alerts. This keeps one
// record per alert and channel on disk, so "did you alert me when 2039 went down?" gets an answer with proof.
//
// A record: { at, test, event: { type, id, title, domain }, channel, outcome, devices, sent, failed, removed,
//             attempts, phones: [{ service, outcome, status, error, tries }], reason }
//   channel  "phone" (the Vodia MCP phone app) or "email"
//   outcome  "sent"      every phone got it (or the email went out)
//            "partly"    some phones got it, some did not
//            "failed"    nothing got through (see phones[].error or reason)
//            "no_phone"  there was nowhere to send it: no administrator phone has notifications turned on
//            "skipped"   not sent on purpose (email off, too many emails this hour), see reason
// Nothing secret is kept: phones are named by push service only, never by address or key.
import { chmodSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

export const KEEP_RECORDS = 1000;
const KEEP_DAYS = 30, DAY = 86_400_000;
const plain = (value, max) => String(value ?? "").replace(/[\r\n\0]/g, " ").trim().slice(0, max);

// One record from what push-v1.js or email-v1.js reported.
export function toRecord({ event, channel, result = {}, test = false, at = new Date().toISOString() }) {
  const phones = Array.isArray(result.phones) ? result.phones.slice(0, 20).map((p) => ({ service: plain(p.service, 40), outcome: plain(p.outcome, 20), status: p.status || null, error: p.error ? plain(p.error, 160) : null, tries: Number(p.tries) || 0 })) : [];
  let outcome = result.outcome;
  if (channel === "phone" && outcome !== "skipped") {
    const devices = Number(result.devices) || 0, sent = Number(result.sent) || 0;
    outcome = !devices ? "no_phone" : sent === devices ? "sent" : sent ? "partly" : "failed";
  }
  return {
    at, test: Boolean(test), channel,
    event: event ? { type: plain(event.type, 20), id: plain(event.id, 160), title: plain(event.title, 160), domain: plain(event.domain, 120) } : null,
    outcome: plain(outcome || "failed", 20),
    devices: Number(result.devices) || 0, sent: Number(result.sent) || 0, failed: Number(result.failed) || 0, removed: Number(result.removed) || 0, attempts: Number(result.attempts) || 0,
    phones, reason: result.why || result.reason ? plain(result.why || result.reason, 200) : null,
  };
}

const plural = (count, one, many = one + "s") => `${count} ${count === 1 ? one : many}`;
function lineOf(r) {
  const what = r.test ? "Test alert" : `${r.event?.type === "recovered" ? "All-clear" : r.event?.type === "reminder" ? "Reminder" : r.event?.type === "briefing" ? "Briefing" : "Alert"} "${r.event?.title}"${r.event?.domain ? ` on ${r.event.domain}` : ""}`;
  const where = r.channel === "email" ? "email" : "phone app";
  if (r.outcome === "sent") return `${what}: ${where} ${r.channel === "phone" ? `delivered to ${plural(r.sent, "phone")}` : "sent"}${r.attempts > r.devices && r.channel === "phone" ? " (after a retry)" : ""}.`;
  if (r.outcome === "partly") return `${what}: ${where} reached ${r.sent} of ${plural(r.devices, "phone")}; ${r.phones.filter((p) => p.outcome !== "sent").map((p) => `${p.service}: ${p.error || p.outcome}`).join("; ")}.`;
  if (r.outcome === "no_phone") return `${what}: NOT sent to the phone app: ${r.reason || "no phone has notifications on"}.`;
  if (r.outcome === "skipped") return `${what}: ${where} skipped: ${r.reason}.`;
  return `${what}: ${where} FAILED${r.reason ? `: ${r.reason}` : ""}${r.phones.length ? ` (${r.phones.map((p) => `${p.service}: ${p.status ? `HTTP ${p.status} ` : ""}${p.error || p.outcome}, ${plural(p.tries, "try", "tries")}`).join("; ")})` : ""}.`;
}

// Newest first, filtered, with counts and a plain summary.
export function summarize(records, { limit = 20, domain, match, hours = 24, now = Date.now() } = {}) {
  const since = now - hours * 3_600_000;
  const needle = String(match || "").toLowerCase();
  const items = records
    .filter((r) => Date.parse(r.at) >= since)
    .filter((r) => !domain || (r.event?.domain || "").toLowerCase() === domain.toLowerCase())
    .filter((r) => !needle || `${r.event?.title} ${r.event?.id}`.toLowerCase().includes(needle))
    .sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
  const counts = { total: items.length, sent: 0, partly: 0, failed: 0, no_phone: 0, skipped: 0 };
  for (const r of items) counts[r.outcome] = (counts[r.outcome] || 0) + 1;
  const range = hours === 24 ? "the last 24 hours" : `the last ${hours} hours`;
  const bad = counts.failed + counts.partly + counts.no_phone;
  const summary = !items.length
    ? `No alerts were sent in ${range}${domain || match ? " for that" : ""}.`
    : `In ${range}: ${plural(counts.total, "alert")} (one per channel): ${counts.sent} delivered${counts.partly ? `, ${counts.partly} partly` : ""}${counts.failed ? `, ${counts.failed} failed` : ""}${counts.no_phone ? `, ${counts.no_phone} with no phone to send to` : ""}${counts.skipped ? `, ${counts.skipped} skipped` : ""}.${bad ? " See the failed ones below." : ""}`;
  return { hours, counts, summary, items: items.slice(0, Math.max(1, Math.min(200, limit))).map((r) => ({ ...r, line: lineOf(r) })) };
}

let current = null;

export function createAlertLog({ file, audit = () => {}, now = () => Date.now() }) {
  let records = [];
  const write = () => {
    const oldest = now() - KEEP_DAYS * DAY;
    records = records.filter((r) => Date.parse(r.at) >= oldest).slice(-KEEP_RECORDS);
    try {
      mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
      const temp = `${file}.tmp`;
      writeFileSync(temp, JSON.stringify(records), { mode: 0o600 });
      chmodSync(temp, 0o600);
      renameSync(temp, file);
    } catch (error) { audit("alert_log_not_saved", { reason: String(error?.message || error).slice(0, 120) }); }
  };
  try {
    const saved = JSON.parse(readFileSync(file, "utf8"));
    if (Array.isArray(saved)) records = saved.filter((r) => r && r.channel && Number.isFinite(Date.parse(r.at)));
  } catch (error) {
    if (error?.code !== "ENOENT") audit("alert_log_unreadable", { reason: String(error?.message || error).slice(0, 120) });
  }
  const api = {
    add(input) {
      const record = toRecord(input);
      records.push(record);
      write();
      audit(record.test ? "alert_test" : "alert_delivery", { channel: record.channel, outcome: record.outcome, title: record.event?.title || null, domain: record.event?.domain || null, sent: record.sent, devices: record.devices });
      return record;
    },
    view: (options) => summarize(records, { ...options, now: now() }),
  };
  current = api;
  return api;
}

// For the AI tools. alertLog is read-only; the test sender and the status are set by the setup page.
export const alertLog = (options) => (current ? current.view(options) : summarize([], options));
let tester = null, status = () => ({});
export function setAlertDebug({ sendTest, statusNow }) { tester = sendTest || null; status = statusNow || status; }
export const alertDebugStatus = () => { try { return status(); } catch (error) { return { error: String(error?.message || error).slice(0, 200) }; } };
export async function sendTestAlert(actor) {
  if (!tester) return { ok: false, reason: "The setup page is not running on this server, so there is no phone app to alert." };
  return tester(actor);
}
export function resetAlertLog() { current = null; tester = null; status = () => ({}); }
