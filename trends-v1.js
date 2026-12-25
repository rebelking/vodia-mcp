// The Trends page: how many changes were made and how calls sounded, per day, week or month.
//   Changes come from this server's own audit log, so they go back as far as that log does.
//   Call quality is kept here, per hour and tenant, from the calls the PBX watch rates. It starts when this is installed.
import { open, stat } from "node:fs/promises";

// The lines of the audit log that are a change on the PBX. History shows the same ones.
export const CHANGE_EVENTS = /^(change_applied_from_page|change_done_without_asking|vodia_change_applied|.*_applied|accounts_deleted|temporary_change_.*)$/;
const PAGE_LINES = new Set(["change_applied_from_page", "change_done_without_asking"]);
const MAYBE = /_applied|done_without_asking|accounts_deleted|temporary_change_/;
const CHUNK = 1024 * 1024, HOUR = 3_600_000, KEEP_HOURS = 400 * 24;

// Reads the log once, then only what was added to it, so a big log costs time one time only.
export function createChangeReader(file) {
  let offset = 0, inode = null, found = [], busy = Promise.resolve();
  const take = (line) => {
    if (!MAYBE.test(line)) return;
    let event; try { event = JSON.parse(line); } catch { return; }
    const at = Date.parse(event?.timestamp), d = event?.details || {};
    if (!CHANGE_EVENTS.test(event?.tool) || !Number.isFinite(at)) return;
    found.push({ at, id: String(d.change_id || ""), page: PAGE_LINES.has(event.tool), again: /_applied$/.test(event.tool), domain: String(d.where || d.domain || d.tenant || "").toLowerCase(), failed: d.failed === true || /failed/.test(event.tool) });
  };
  async function catchUp() {
    const info = await stat(file).catch((error) => { if (error.code === "ENOENT") return null; throw error; });
    // Another file, or a shorter one: the log was started again.
    if (!info || info.ino !== inode || info.size < offset) { offset = 0; found = []; inode = info?.ino ?? null; }
    if (!info || info.size === offset) return;
    const handle = await open(file, "r");
    try {
      const buffer = Buffer.alloc(CHUNK);
      let rest = Buffer.alloc(0), at = offset;
      while (at < info.size) {
        const { bytesRead } = await handle.read(buffer, 0, Math.min(CHUNK, info.size - at), at);
        if (!bytesRead) break;
        at += bytesRead;
        const all = Buffer.concat([rest, buffer.subarray(0, bytesRead)]), end = all.lastIndexOf(10) + 1;
        if (end) for (const line of all.toString("utf8", 0, end).split("\n")) take(line);
        rest = Buffer.from(all.subarray(end));
        // A line that is still being written is read next time.
        offset = at - rest.length;
      }
    } finally { await handle.close(); }
  }
  return async () => {
    busy = busy.catch(() => {}).then(catchUp);
    await busy;
    // The tool's own "applied" line repeats the page's line for the same change.
    const shown = new Set(found.filter((item) => item.page).map((item) => item.id));
    return found.filter((item) => item.page || !(item.again && shown.has(item.id)));
  };
}

export function createQualityLog(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS call_quality (hour INTEGER NOT NULL, domain TEXT NOT NULL, calls INTEGER NOT NULL, mos_sum REAL NOT NULL, bad INTEGER NOT NULL,
    PRIMARY KEY (hour, domain)) WITHOUT ROWID`);
  const save = db.prepare(`INSERT INTO call_quality (hour, domain, calls, mos_sum, bad) VALUES (?, ?, 1, ?, ?)
    ON CONFLICT (hour, domain) DO UPDATE SET calls = calls + 1, mos_sum = mos_sum + excluded.mos_sum, bad = bad + excluded.bad`);
  const read = db.prepare("SELECT hour, SUM(calls) AS calls, SUM(mos_sum) AS sum, SUM(bad) AS bad FROM call_quality WHERE hour >= ? GROUP BY hour ORDER BY hour");
  const readOne = db.prepare("SELECT hour, calls, mos_sum AS sum, bad FROM call_quality WHERE hour >= ? AND domain = ? ORDER BY hour"), each = db.prepare("SELECT domain, SUM(calls) AS calls, SUM(mos_sum) AS sum, SUM(bad) AS bad FROM call_quality WHERE hour >= ? GROUP BY domain");
  const firstOne = db.prepare("SELECT MIN(hour) AS hour FROM call_quality WHERE domain = ?");
  const drop = db.prepare("DELETE FROM call_quality WHERE hour < ?"), first = db.prepare("SELECT MIN(hour) AS hour FROM call_quality");
  return {
    // A call counts with its worst side, the same as in the call quality tool. A call without a MOS is left out.
    add(domain, calls, now = Date.now()) {
      for (const call of calls) {
        const scores = call.legs.map((leg) => leg.mos).filter((mos) => typeof mos === "number" && mos > 0 && mos <= 5);
        if (!scores.length) continue;
        const at = Date.parse(call.at || ""), when = Number.isFinite(at) && at <= now ? at : now;
        save.run(Math.floor(when / HOUR), domain, Math.min(...scores), call.bad ? 1 : 0);
      }
      drop.run(Math.floor(now / HOUR) - KEEP_HOURS);
    },
    since: (ms, domain) => (domain ? readOne.all(Math.floor(ms / HOUR), domain) : read.all(Math.floor(ms / HOUR))).map((row) => ({ at: row.hour * HOUR, calls: row.calls, sum: row.sum, bad: row.bad })),
    // Every tenant with checked calls, the one with the largest share of bad calls first.
    tenants: (ms) => each.all(Math.floor(ms / HOUR)).map((row) => ({ domain: row.domain, calls: row.calls, bad: row.bad, mos: round(row.sum / row.calls) })).sort((a, b) => b.bad / b.calls - a.bad / a.calls || a.mos - b.mos),
    start: (domain) => { const { hour } = domain ? firstOne.get(domain) : first.get(); return hour === null ? null : hour * HOUR; },
  };
}

const round = (value) => Math.round(value * 100) / 100;
const total = (rows) => {
  const sum = rows.reduce((all, row) => ({ calls: all.calls + row.calls, sum: all.sum + row.sum, bad: all.bad + row.bad }), { calls: 0, sum: 0, bad: 0 });
  return { calls: sum.calls, bad: sum.bad, mos: sum.calls ? round(sum.sum / sum.calls) : null };
};
export const lastDay = (quality, now = Date.now()) => total(quality.since(now - 24 * HOUR));

// Days are the days of the person who looks, not of the server.
export function dayNamer(zone) {
  let format; const make = (timeZone) => new Intl.DateTimeFormat("en-CA", { timeZone, year: "numeric", month: "2-digit", day: "2-digit" });
  try { format = make(String(zone || "UTC").slice(0, 60)); } catch { format = make("UTC"); }
  return (ms) => { const part = Object.fromEntries(format.formatToParts(ms).map(({ type, value }) => [type, value])); return `${part.year}-${part.month}-${part.day}`; };
}
const shift = (day, by) => new Date(Date.parse(`${day}T00:00:00Z`) + by * 24 * HOUR).toISOString().slice(0, 10);
const STARTS = {
  day: (day) => day,
  week: (day) => shift(day, -((new Date(`${day}T00:00:00Z`).getUTCDay() + 6) % 7)), // Weeks start on Monday.
  month: (day) => `${day.slice(0, 7)}-01`,
};
const COUNT = { day: 30, week: 12, month: 12 };

export function trends({ by = "day", zone, changes, quality, domain = "", now = Date.now() }) {
  if (domain) changes = changes.filter((item) => item.domain === domain);
  if (!COUNT[by]) by = "day";
  const dayOf = dayNamer(zone), today = dayOf(now), starts = [STARTS[by](today)];
  while (starts.length < COUNT[by]) starts.unshift(STARTS[by](shift(starts[0], -1)));
  const rows = new Map(starts.map((start) => [start, { start, changes: 0, failed: 0, quality: [] }])), rowOf = (ms) => rows.get(STARTS[by](dayOf(ms)));
  const done = changes.filter((item) => !item.failed), oldest = Date.parse(`${starts[0]}T00:00:00Z`) - 24 * HOUR;
  for (const item of changes) { const row = item.at >= oldest && rowOf(item.at); if (row) row[item.failed ? "failed" : "changes"]++; }
  const heard = quality.since(oldest, domain).filter((item) => { const row = rowOf(item.at); row?.quality.push(item); return row; });
  const recent = done.filter((item) => item.at >= now - 33 * 24 * HOUR).map((item) => dayOf(item.at)), since = (start) => recent.filter((day) => day >= start).length;
  return {
    by, domain, tenants: quality.tenants(oldest), totals: { today: since(today), week: since(STARTS.week(today)), month: since(STARTS.month(today)) },
    firstChange: changes.length ? new Date(changes.reduce((least, item) => Math.min(least, item.at), Infinity)).toISOString() : null,
    quality: { ...total(heard), since: quality.start(domain) && new Date(quality.start(domain)).toISOString() },
    rows: [...rows.values()].map(({ quality: list, ...row }) => ({ ...row, ...total(list) })),
  };
}
