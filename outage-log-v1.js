// Outage history for the PBX trouble watch: what went down, when, for how long, and what is still down.
// The watch (watch-v1.js) only keeps what is open now, in memory. This keeps one record per outage on disk, so
// the setup page and the AI app can sum up what happened, also after a restart or an update.
//
// A record: { id, kind, domain, name, account, detail, start, end, how }
//   how  "open"     still down
//        "back"     came back at end
//        "joined"   the phone became part of a bigger outage (3 or more phones) that has its own record
//        "unknown"  the server restarted while it was down, so when it came back was not seen
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, readSync, renameSync, statSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

export const KEEP_DAYS = 90;
const KEEP_RECORDS = 5000;
const DAY = 86_400_000;
const AUDIT_READ = 16 * 1024 * 1024;

// The thing that failed, without the words around it. The same for a "down" and a "back" title.
export const nameOf = (title) => String(title || "")
  .replace(/^Phone (lost registration|registered again): /, "").replace(/^Trunk (.*) is (down|back)$/, "$1")
  .replace(/^(Poor call quality on|Call quality is good again on) /, "")
  .replace(/^(\d+ phones)(: registrations are back| lost registration)$/, "$1").slice(0, 160);
const kindOf = (title) => /^Phone /.test(title) ? "phone" : /^\d+ phones/.test(title) ? "phones" : /^Trunk /.test(title) ? "trunk" : /^PBX /.test(title) ? "system" : "quality";

export function minutesText(minutes) {
  const total = Math.max(1, Math.round(minutes));
  if (total < 60) return `${total} min`;
  const days = Math.floor(total / 1440), hours = Math.floor((total % 1440) / 60), rest = total % 60;
  return [days && `${days} d`, hours && `${hours} h`, !days && rest && `${rest} min`].filter(Boolean).join(" ");
}

// Adds one watch event to the records (changed in place).
export function apply(records, event) {
  const at = event.at, open = records.find((r) => r.id === event.id && (r.how === "open"));
  if (event.type === "trouble") {
    if (open) return;
    // Down again right after a restart: the same outage goes on.
    const cut = records.find((r) => r.id === event.id && r.how === "unknown" && r.end === null && r.resume);
    if (cut) { cut.how = "open"; delete cut.resume; return; }
    records.push({ id: event.id, kind: event.kind, domain: event.domain, name: nameOf(event.title), account: event.account ?? null, detail: String(event.detail || "").slice(0, 400), start: event.since || at, end: null, how: "open" });
  } else if (open) { open.end = at; open.how = event.type === "joined" ? "joined" : "back"; }
}

// Outages of before this log existed, from the audit log's own pbx_trouble / pbx_recovered lines.
export function fromAudit(text) {
  const records = [];
  for (const line of String(text).split("\n")) {
    if (!/"pbx_(trouble|recovered)"/.test(line)) continue;
    let event; try { event = JSON.parse(line); } catch { continue; }
    const title = event?.details?.title, domain = event?.details?.domain;
    if (!title || !domain || !Number.isFinite(Date.parse(event.timestamp))) continue;
    const kind = kindOf(title), name = nameOf(title), id = `audit:${kind}:${domain}:${name}`;
    apply(records, { type: event.tool === "pbx_trouble" ? "trouble" : "recovered", at: event.timestamp, id, kind, domain, title, account: kind === "phone" ? /^extension (\S+)/.exec(name)?.[1] ?? null : null });
  }
  return records;
}

function readTail(file) {
  if (!file || !existsSync(file)) return "";
  const size = statSync(file).size, from = Math.max(0, size - AUDIT_READ), fd = openSync(file, "r");
  try { const buffer = Buffer.alloc(size - from); readSync(fd, buffer, 0, buffer.length, from); return buffer.toString("utf8"); } finally { closeSync(fd); }
}

const plural = (count, one, many = one + "s") => `${count} ${count === 1 ? one : many}`;

// The records of the last days, newest first, with counts and one or two plain sentences.
export function summarize(records, { days = 1, domain, now = Date.now() } = {}) {
  const since = now - days * DAY;
  const items = records
    .filter((r) => (!domain || r.domain.toLowerCase() === domain.toLowerCase()) && (r.how === "open" || Date.parse(r.end || r.start) >= since))
    .map(({ resume, ...r }) => ({ ...r, minutes: r.how === "unknown" ? null : Math.max(1, Math.round(((r.end ? Date.parse(r.end) : now) - Date.parse(r.start)) / 60000)) }))
    .sort((a, b) => Date.parse(b.start) - Date.parse(a.start));
  const of = (...kinds) => items.filter((r) => kinds.includes(r.kind));
  const counts = { phones: of("phone").length, phoneGroups: of("phones").length, trunks: of("trunk").length, quality: of("quality").length, system: of("system").length, openNow: items.filter((r) => r.how === "open").length };
  const range = days === 1 ? "the last 24 hours" : `the last ${days} days`;
  let summary = `Nothing went down in ${range}.`;
  if (items.length) {
    const parts = [
      counts.system && plural(counts.system, "problem with the PBX itself", "problems with the PBX itself"),
      plural(counts.phones, "phone outage"), counts.phoneGroups && plural(counts.phoneGroups, "outage of 3 or more phones at once", "outages of 3 or more phones at once"),
      plural(counts.trunks, "trunk outage"), counts.quality && plural(counts.quality, "call quality problem"),
    ].filter(Boolean);
    const longest = items.filter((r) => r.minutes !== null && r.how !== "joined" && r.kind !== "quality").sort((a, b) => b.minutes - a.minutes)[0];
    summary = `In ${range}: ${parts.join(", ")}. ${counts.openNow ? `${counts.openNow} still open now.` : "Nothing is open now."}${longest ? ` Longest: ${longest.name}, ${minutesText(longest.minutes)}.` : ""}`;
  }
  return { days, since: new Date(since).toISOString(), counts, summary, items };
}

let current = null;

export function createOutageLog({ file, auditFile, audit = () => {}, now = () => Date.now() }) {
  let records = [];
  const write = () => {
    const oldest = now() - KEEP_DAYS * DAY;
    records = records.filter((r) => r.how === "open" || Date.parse(r.end || r.start) >= oldest).slice(-KEEP_RECORDS);
    try {
      mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
      const temp = `${file}.tmp`;
      writeFileSync(temp, JSON.stringify(records), { mode: 0o600 });
      chmodSync(temp, 0o600);
      renameSync(temp, file);
    } catch (error) { audit("outage_log_not_saved", { reason: String(error?.message || error).slice(0, 120) }); }
  };
  try {
    const saved = JSON.parse(readFileSync(file, "utf8"));
    if (Array.isArray(saved)) records = saved.filter((r) => r && r.id && r.domain && Number.isFinite(Date.parse(r.start)));
  } catch (error) {
    if (error?.code !== "ENOENT") audit("outage_log_unreadable", { reason: String(error?.message || error).slice(0, 120) });
    try { records = fromAudit(readTail(auditFile)); } catch {}
  }
  // Whatever was down when the server stopped: the watch starts fresh, so its end may never be seen.
  for (const r of records) { delete r.resume; if (r.how === "open") { r.how = "unknown"; r.resume = true; } }
  write();
  const api = {
    add(event) { apply(records, event); write(); },
    view: (options) => summarize(records, { ...options, now: now() }),
  };
  current = api;
  return api;
}

// For the AI tools: read only.
export const outageHistory = (options) => (current ? current.view(options) : summarize([], options));
export function resetOutageLog() { current = null; }
