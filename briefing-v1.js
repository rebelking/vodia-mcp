// The morning briefing: one message a day with what needs the administrator, what happened, and what is coming up.
//
// It reads what this server already wrote down (the trouble watch, outage history, security watch, reminders and the
// approval page), so it asks the PBX nothing extra and changes nothing. An administrator turns it on, on the setup page,
// with a time in their own time zone: a server mostly runs on UTC and would send it in the middle of the night.
//
// It never says that all is well when the watch could not see the PBX.
import { minutesText } from "./outage-log-v1.js";

const MIN = 60_000, HOUR = 60 * MIN, LATEST = 180; // minutes: after that, a briefing that was missed is skipped
export class BriefingProblem extends Error {}
const clean = (value, max) => String(value ?? "").replace(/[\u0000-\u001f\u007f<>`]+/g, " ").replace(/\s+/g, " ").trim().slice(0, max);
const plural = (count, one, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;
const OFF = Object.freeze({ on: false, time: "08:00", zone: "", days: "all", lastDay: "", lastAt: null });

// The day, the minute of the day and the weekday where the administrator is.
export function localNow(zone, at) {
  const part = Object.fromEntries(new Intl.DateTimeFormat("en-US", { timeZone: zone, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", weekday: "short" }).formatToParts(at).map((p) => [p.type, p.value]));
  return { day: `${part.year}-${part.month}-${part.day}`, minute: Number(part.hour) * 60 + Number(part.minute), weekday: part.weekday };
}
const minuteOf = (time) => Number(time.slice(0, 2)) * 60 + Number(time.slice(3));

// One line for each thing that went down. The same phone is one line, however often it dropped.
function whatHappened(items, week) {
  const byId = new Map();
  for (const item of items) { if (item.how === "joined") continue; const key = `${item.kind}|${item.domain}|${item.name}`; byId.set(key, [...(byId.get(key) || []), item]); }
  return [...byId.values()].map((list) => {
    const { kind, domain, name } = list[0], longest = Math.max(0, ...list.map((item) => item.minutes || 0)), open = list.some((item) => item.how === "open");
    const before = week.filter((item) => item.kind === kind && item.domain === domain && item.name === name), nights = new Set(before.map((item) => String(item.start).slice(0, 10))).size;
    const routine = !open && nights >= 4 && before.every((item) => item.minutes !== null && item.minutes <= 5);
    const what = { trunk: `Trunk ${name}`, quality: `Call quality on ${name}` }[kind] || `${name.charAt(0).toUpperCase()}${name.slice(1)}`;
    const text = [list.length > 1 ? `${list.length} times` : null, open ? "still open" : longest ? `${list.length > 1 ? "longest " : ""}${minutesText(longest)}` : "how long was not seen", routine ? `short, on ${nights} of the last 7 days` : nights > 1 ? `on ${nights} days this week` : null].filter(Boolean).join(", ");
    return { title: clean(what, 120), text, domain: clean(domain, 120), routine, minutes: longest };
  }).sort((a, b) => a.routine - b.routine || b.minutes - a.minutes);
}

// parts: what each watch knows. Any of them may fail; that is said, and the rest still counts.
export function buildBriefing({ trouble, outages, security, reminders, waiting, outside }, { hours = 24, now = Date.now() } = {}) {
  const missing = [], get = (name, read, empty) => { try { return read() ?? empty; } catch { missing.push(name); return empty; } };
  const seen = get("the trouble watch", trouble, null), days = Math.max(1, Math.round(hours / 24));
  const down = get("the outage history", () => outages(days), { items: [] }), week = get("the outage history", () => outages(7), { items: [] });
  const guard = get("the security watch", () => security(hours), null), notes = get("the reminders", reminders, []), asks = get("the approval page", waiting, []);
  const open = (seen?.open || []).filter((item) => item.type !== "recovered"), needs = [];
  const last = Date.parse(seen?.lastCheck || ""), blind = Boolean(seen) && (!seen.watching || !(now - last < 15 * MIN));
  if (blind && !open.some((item) => /^PBX (not answering|refuses)/.test(item.title))) needs.push({ kind: "watch", title: "The PBX watch can't see the PBX", text: seen.lastCheck ? `Its last good look was ${minutesText((now - last) / MIN)} ago, so problems after that are not in here.` : "It has not had a good look yet, so problems may be missing here." });
  for (const item of open) needs.push({ kind: "trouble", title: clean(item.title, 120), domain: clean(item.domain, 120), text: clean(item.found ? [item.found.cause, item.found.next].filter(Boolean).join(" ") : item.detail, 300) });
  if (guard?.totals?.customersBlocked) needs.push({ kind: "security", title: `${plural(guard.totals.customersBlocked, "address", "addresses")} in use on your PBX ${guard.totals.customersBlocked === 1 ? "was" : "were"} blocked`, text: "A customer may be locked out. See the Security page." });
  if (guard?.totals?.signIns) needs.push({ kind: "security", title: `${plural(guard.totals.signIns, "sign-in")} to check`, text: "It worked after many failed tries. See the Security page." });
  for (const item of notes.filter((note) => note.state === "due")) needs.push({ kind: "reminder", title: `Reminder: ${clean(item.title, 100)}`, text: clean(item.last?.text || item.note, 200) });
  if (asks.length) needs.push({ kind: "approval", title: `${plural(asks.length, "change")} waiting for your approval`, text: clean(asks.slice(0, 3).map((ask) => ask.title).filter(Boolean).join(", "), 200) });
  const unseen = outside ? get("the outside check", outside, null) : null; if (unseen) needs.push({ kind: "outside", title: clean(unseen.title, 120), text: clean(unseen.text, 300) });
  const happened = whatHappened(down.items, week.items);
  if (guard?.totals?.blocks) happened.push({ title: `The PBX blocked ${plural(guard.totals.addresses, "address", "addresses")}`, text: `${plural(guard.totals.blocks, "time")}`, routine: !guard.totals.customersBlocked });
  const ahead = notes.filter((note) => note.state === "open" && Date.parse(note.due) < now + 24 * HOUR).map((note) => ({ title: clean(note.title, 100), at: note.due }));
  const sure = Boolean(seen) && !blind && !missing.length;
  const headline = needs.length ? `${plural(needs.length, "thing needs", "things need")} you.` : sure ? "All good. Nothing needs you." : "Nothing found that needs you, but not everything could be checked.";
  return { at: new Date(now).toISOString(), hours, headline, good: !needs.length && sure, needs, happened, ahead, missing };
}
// The few lines that fit in a notification: what needs them first, then what happened.
export function briefingText(b, max = 330) {
  const routine = b.happened.filter((item) => item.routine && !/^The PBX blocked/.test(item.title)), news = b.happened.filter((item) => !routine.includes(item));
  const lines = [...b.needs.slice(0, 3).map((item) => `\u2022 ${item.title}`), b.needs.length > 3 && `\u2022 and ${b.needs.length - 3} more`,
    b.happened.length ? `Last ${b.hours} h: ${[...news.slice(0, 3).map((item) => `${item.title} (${item.text})`), news.length > 3 && `${news.length - 3} more`, routine.length && `${plural(routine.length, "routine short drop")}`].filter(Boolean).join(", ")}.` : `Last ${b.hours} h: nothing went down.`,
    b.ahead.length && `Today: ${plural(b.ahead.length, "reminder")}.`, b.missing.length && `Could not read ${b.missing.join(" and ")}.`].filter(Boolean);
  const text = lines.join("\n"); return text.length > max ? `${text.slice(0, max - 3)}...` : text;
}

let current = null;
export function createBriefing({ db, sources, send = () => {}, audit = () => {}, now = () => Date.now() }) {
  const load = () => { try { return { ...OFF, ...JSON.parse(db.prepare("SELECT value FROM mcp_settings WHERE name='briefing'").get()?.value || "{}") }; } catch { return { ...OFF }; } };
  const store = (value, by) => db.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES ('briefing',?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,changed_at=excluded.changed_at,changed_by=excluded.changed_by").run(JSON.stringify(value), now(), clean(by, 120));
  function save(input, by) {
    const time = String(input?.time ?? ""), zone = String(input?.zone ?? "").slice(0, 60), days = input?.days === "weekdays" ? "weekdays" : "all", on = input?.on === true;
    if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(time)) throw new BriefingProblem("Choose a time, such as 08:00.");
    try { if (!zone) throw 0; new Intl.DateTimeFormat("en-US", { timeZone: zone }); } catch { throw new BriefingProblem("Choose a time zone, such as America/New_York."); }
    const before = load(), here = localNow(zone, now());
    // Turned on after today's time: the first one comes tomorrow, not right away.
    const lastDay = here.minute >= minuteOf(time) ? here.day : before.lastDay === here.day && before.time === time && before.zone === zone ? before.lastDay : "";
    store({ on, time, zone, days, lastDay, lastAt: before.lastAt }, by); audit("briefing_saved", { by: clean(by, 120), on, time, zone, days }); return view();
  }
  const view = () => { const { lastDay, ...settings } = load(); return settings; };
  const build = (hours = 24) => buildBriefing(sources, { hours, now: now() });
  const deliver = (b) => send({ type: "briefing", kind: "briefing", id: "morning", domain: "", title: b.good ? "Morning briefing: all good" : `Morning briefing: ${b.headline.replace(/\.$/, "")}`, detail: briefingText(b), briefing: b });
  async function sendNow(by) { const b = build(); audit("briefing_sent", { by: clean(by, 120), needs: b.needs.length }); await deliver(b); return b; }
  let busy = false;
  async function tick() {
    const s = load(); if (busy || !s.on || !s.zone) return false;
    const here = localNow(s.zone, now()), late = here.minute - minuteOf(s.time);
    if (s.lastDay === here.day || late < 0 || late > LATEST || (s.days === "weekdays" && /Sat|Sun/.test(here.weekday))) return false;
    busy = true;
    try {
      // Written down before it is sent: one too few beats the same one every minute.
      db.prepare("UPDATE mcp_settings SET value=? WHERE name='briefing'").run(JSON.stringify({ ...s, lastDay: here.day, lastAt: new Date(now()).toISOString() }));
      const b = build(s.days === "weekdays" && here.weekday === "Mon" ? 72 : 24); audit("briefing_sent", { by: "the clock", needs: b.needs.length }); await deliver(b); return true;
    } finally { busy = false; }
  }
  function start({ everyMs = Number(process.env.VODIA_BRIEFING_EVERY_MS) || 30_000 } = {}) { const timer = setInterval(() => tick().catch((error) => audit("briefing_failed", { reason: clean(error?.message, 160) })), everyMs); timer.unref?.(); return { stop: () => clearInterval(timer) }; }
  return current = { view, save, build, sendNow, tick, start };
}
export const briefing = () => current;
export const resetBriefing = () => { current = null; };
