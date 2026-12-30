// Schedules: one person's calendar that a voice agent can offer times from and book into, for example a doctor's.
// The person marks busy times on a small page of their own (/schedule). They get no account on this server, so they
// never see the PBX, other tenants or the AI tools. The voice agent has a key that works for its one calendar only:
// it can ask for open times and book one, and it can't read who is booked.
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const WEB = join(dirname(fileURLToPath(import.meta.url)), "portal");
export const DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
const DAY_NAMES = { mon: "Monday", tue: "Tuesday", wed: "Wednesday", thu: "Thursday", fri: "Friday", sat: "Saturday", sun: "Sunday" };
export const DEFAULT_HOURS = { mon: [["09:00", "17:00"]], tue: [["09:00", "17:00"]], wed: [["09:00", "17:00"]], thu: [["09:00", "17:00"]], fri: [["09:00", "17:00"]], sat: [], sun: [] };
const LINK_DAYS = 7, DEVICE_DAYS = 90, KEEP_DAYS = 90, MAX_PER_CALL = 2;
const COOKIE = "vodia_schedule";
const now = () => Math.floor(Date.now() / 1000);
const sha = (value) => createHash("sha256").update(String(value)).digest("hex");
const words = (value, max) => String(value ?? "").replace(/[\p{Cc}\p{Cf}]/gu, " ").replace(/\s+/g, " ").trim().slice(0, max);
export class ScheduleProblem extends Error { constructor(status, message) { super(message); this.status = status; } }
const wrong = (message) => new ScheduleProblem(422, message);

// ---- Dates and time zones ----

const formats = new Map();
function parts(zone, seconds) {
  if (!formats.has(zone)) formats.set(zone, new Intl.DateTimeFormat("en-US", { timeZone: zone, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" }));
  return Object.fromEntries(formats.get(zone).formatToParts(new Date(seconds * 1000)).map((part) => [part.type, Number(part.value)]));
}
const two = (value) => String(value).padStart(2, "0");
export const localDate = (zone, seconds) => { const p = parts(zone, seconds); return `${p.year}-${two(p.month)}-${two(p.day)}`; };
export const localTime = (zone, seconds) => { const p = parts(zone, seconds); return `${two(p.hour)}:${two(p.minute)}`; };
// The moment a wall clock shows this date and time, or null for a time that is skipped when the clocks go forward.
export function moment(zone, date, time) {
  const wanted = Date.parse(`${date}T${time}:00Z`) / 1000;
  if (!Number.isFinite(wanted)) return null;
  for (const guess of [wanted + 86400, wanted - 86400]) {
    const p = parts(zone, guess), shift = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second) / 1000 - guess, at = wanted - shift;
    if (localDate(zone, at) === date && localTime(zone, at) === time) return at;
  }
  return null;
}
export const addDays = (date, count) => new Date(Date.parse(`${date}T12:00:00Z`) + count * 86400000).toISOString().slice(0, 10);
const weekday = (date) => DAYS[(new Date(`${date}T12:00:00Z`).getUTCDay() + 6) % 7];
const goodDate = (value) => /^\d{4}-\d{2}-\d{2}$/.test(value) && Number.isFinite(Date.parse(`${value}T12:00:00Z`)) && addDays(value, 0) === value;
const clock = (time) => { const [h, m] = time.split(":").map(Number); return `${h % 12 || 12}:${two(m)} ${h < 12 ? "AM" : "PM"}`; };
const spokenDate = (date) => new Date(`${date}T12:00:00Z`).toLocaleDateString("en-US", { timeZone: "UTC", weekday: "long", month: "long", day: "numeric" });
const minutes = (time) => Number(time.slice(0, 2)) * 60 + Number(time.slice(3));
const asTime = (count) => `${two(Math.floor(count / 60))}:${two(count % 60)}`;

// ---- What an administrator or the person chooses ----

export function cleanHours(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw wrong("Give the business hours for each day.");
  const out = {};
  for (const day of DAYS) {
    const rows = value[day] ?? [];
    if (!Array.isArray(rows) || rows.length > 4) throw wrong(`Use at most 4 time ranges on ${DAY_NAMES[day]}.`);
    out[day] = rows.map((row) => {
      const [from, till] = Array.isArray(row) ? row.map(String) : [];
      if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(from || "") || !/^([01]\d|2[0-3]):[0-5]\d$/.test(till || "")) throw wrong(`Write the hours on ${DAY_NAMES[day]} like 09:00 to 17:00.`);
      if (minutes(till) <= minutes(from)) throw wrong(`On ${DAY_NAMES[day]}, the closing time must be after the opening time.`);
      return [from, till];
    }).sort((a, b) => minutes(a[0]) - minutes(b[0]));
    if (out[day].some((row, i) => i && minutes(row[0]) < minutes(out[day][i - 1][1]))) throw wrong(`Two time ranges on ${DAY_NAMES[day]} overlap.`);
  }
  if (!DAYS.some((day) => out[day].length)) throw wrong("Open at least one day.");
  return out;
}
export const hoursText = (hours) => DAYS.map((day) => `${DAY_NAMES[day]}: ${hours[day].length ? hours[day].map(([a, b]) => `${clock(a)} to ${clock(b)}`).join(" and ") : "closed"}`).join("; ");
const within = (value, low, high, fallback, message) => { const n = value === undefined || value === null || value === "" ? fallback : Number(value); if (!Number.isInteger(n) || n < low || n > high) throw wrong(message); return n; };
export function cleanSchedule(input = {}) {
  const name = words(input.name, 80), tenant = String(input.tenant || "").trim().toLowerCase(), timezone = words(input.timezone, 60);
  if (!name) throw wrong("Give the calendar a name, such as Dr. Rivera.");
  if (!/^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/.test(tenant)) throw wrong("Choose a tenant.");
  try { if (!timezone) throw 0; new Intl.DateTimeFormat("en-US", { timeZone: timezone }); } catch { throw wrong("Choose a time zone, such as America/New_York."); }
  return {
    name, tenant, timezone, hours: cleanHours(input.hours ?? DEFAULT_HOURS),
    slotMinutes: within(input.slotMinutes, 10, 240, 30, "An appointment can take 10 to 240 minutes."),
    noticeMinutes: within(input.noticeMinutes, 0, 10080, 120, "The shortest notice can be 0 minutes to 7 days."),
    daysAhead: within(input.daysAhead, 1, 180, 30, "Callers can book 1 to 180 days ahead."),
  };
}

// ---- Storage ----

let db = null;
export function setScheduleStore(database) {
  db = database;
  db.exec(`CREATE TABLE IF NOT EXISTS schedules (id TEXT PRIMARY KEY, tenant TEXT NOT NULL, name TEXT NOT NULL, timezone TEXT NOT NULL, hours TEXT NOT NULL, slot_minutes INTEGER NOT NULL,
      notice_minutes INTEGER NOT NULL, days_ahead INTEGER NOT NULL, agent_key TEXT NOT NULL, agent_key_hash TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, created_by TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS schedule_busy (id TEXT PRIMARY KEY, schedule_id TEXT NOT NULL, start_at INTEGER NOT NULL, end_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS schedule_busy_when ON schedule_busy (schedule_id, start_at);
    CREATE TABLE IF NOT EXISTS schedule_bookings (id TEXT PRIMARY KEY, schedule_id TEXT NOT NULL, start_at INTEGER NOT NULL, end_at INTEGER NOT NULL, name TEXT NOT NULL, phone TEXT NOT NULL,
      reason TEXT NOT NULL, call_hash TEXT, status TEXT NOT NULL, created_at INTEGER NOT NULL);
    CREATE UNIQUE INDEX IF NOT EXISTS schedule_one_booking ON schedule_bookings (schedule_id, start_at) WHERE status='booked';
    CREATE TABLE IF NOT EXISTS schedule_links (token_hash TEXT PRIMARY KEY, schedule_id TEXT NOT NULL, expires_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS schedule_devices (session_hash TEXT PRIMARY KEY, schedule_id TEXT NOT NULL, csrf TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)`);
}
const store = () => { if (!db) throw new ScheduleProblem(503, "Schedules need the setup page, which is not running on this server."); return db; };
const view = (row) => row && { id: row.id, tenant: row.tenant, name: row.name, timezone: row.timezone, hours: JSON.parse(row.hours), slotMinutes: row.slot_minutes, noticeMinutes: row.notice_minutes, daysAhead: row.days_ahead };
export function getSchedule(id) {
  const found = view(store().prepare("SELECT * FROM schedules WHERE id=?").get(String(id || "")));
  if (!found) throw new ScheduleProblem(404, "That calendar does not exist any more.");
  return found;
}
// For lists and AI apps: how many appointments there are, never whose.
export function listSchedules(tenant = "") {
  const rows = tenant ? store().prepare("SELECT * FROM schedules WHERE tenant=? ORDER BY name").all(String(tenant).toLowerCase()) : store().prepare("SELECT * FROM schedules ORDER BY tenant,name").all();
  return rows.map((row) => ({ ...view(row), hoursText: hoursText(JSON.parse(row.hours)),
    upcoming: db.prepare("SELECT COUNT(*) AS n FROM schedule_bookings WHERE schedule_id=? AND status='booked' AND end_at>?").get(row.id, now()).n,
    devices: db.prepare("SELECT COUNT(*) AS n FROM schedule_devices WHERE schedule_id=? AND expires_at>?").get(row.id, now()).n }));
}
export function createSchedule(input, by) {
  const clean = cleanSchedule(input);
  if (listSchedules(clean.tenant).some((row) => row.name.toLowerCase() === clean.name.toLowerCase())) throw new ScheduleProblem(409, `${clean.tenant} already has a calendar named ${clean.name}.`);
  const id = randomUUID(), key = `vcal_${randomBytes(32).toString("hex")}`;
  store().prepare("INSERT INTO schedules (id,tenant,name,timezone,hours,slot_minutes,notice_minutes,days_ahead,agent_key,agent_key_hash,created_at,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
    .run(id, clean.tenant, clean.name, clean.timezone, JSON.stringify(clean.hours), clean.slotMinutes, clean.noticeMinutes, clean.daysAhead, key, sha(key), now(), String(by || "setup page"));
  return getSchedule(id);
}
export function removeSchedule(id) {
  const found = getSchedule(id);
  for (const table of ["schedule_busy", "schedule_bookings", "schedule_links", "schedule_devices"]) db.prepare(`DELETE FROM ${table} WHERE schedule_id=?`).run(found.id);
  db.prepare("DELETE FROM schedules WHERE id=?").run(found.id);
  return found;
}
// Only for the moment an approved script is sent to the PBX.
export const scheduleAgentKey = (id) => store().prepare("SELECT agent_key FROM schedules WHERE id=?").get(String(id || ""))?.agent_key || null;
const byAgentKey = (key) => view(store().prepare("SELECT * FROM schedules WHERE agent_key_hash=?").get(sha(key)));
// Callers' names and numbers are not kept longer than they are useful.
export function forgetOld() {
  if (!db) return;
  db.prepare("DELETE FROM schedule_bookings WHERE end_at<?").run(now() - KEEP_DAYS * 86400);
  db.prepare("DELETE FROM schedule_busy WHERE end_at<?").run(now() - KEEP_DAYS * 86400);
  db.prepare("DELETE FROM schedule_links WHERE expires_at<?").run(now());
  db.prepare("DELETE FROM schedule_devices WHERE expires_at<?").run(now());
}

// ---- Times ----

// Every appointment time on one day inside the business hours, with what is in it.
export function dayTimes(schedule, date) {
  const slots = [], length = schedule.slotMinutes * 60;
  for (const [from, till] of schedule.hours[weekday(date)] || []) {
    for (let at = minutes(from); at + schedule.slotMinutes <= minutes(till); at += schedule.slotMinutes) {
      const start = moment(schedule.timezone, date, asTime(at));
      if (start !== null) slots.push({ id: `${date}T${asTime(at)}`, date, time: asTime(at), start, end: start + length });
    }
  }
  if (!slots.length) return slots;
  const first = slots[0].start, last = slots.at(-1).end;
  const busy = store().prepare("SELECT start_at,end_at FROM schedule_busy WHERE schedule_id=? AND start_at<? AND end_at>?").all(schedule.id, last, first);
  const booked = db.prepare("SELECT id,start_at,end_at,name,phone,reason FROM schedule_bookings WHERE schedule_id=? AND status='booked' AND start_at<? AND end_at>?").all(schedule.id, last, first);
  const hits = (slot) => (row) => row.start_at < slot.end && row.end_at > slot.start;
  return slots.map((slot) => { const booking = booked.find(hits(slot)); return { ...slot, state: booking ? "booked" : busy.some(hits(slot)) ? "busy" : "open", ...(booking ? { booking } : {}) }; });
}
const sayTime = (slot) => `${spokenDate(slot.date)} at ${clock(slot.time)}`;
const PARTS = { morning: (slot) => slot.time < "12:00", afternoon: (slot) => slot.time >= "12:00" && slot.time < "17:00", evening: (slot) => slot.time >= "17:00" };
// Times a caller may be offered: open, inside the hours, and not too soon or too far away.
export function openTimes(schedule, { date = "", part = "", limit = 6 } = {}) {
  const today = localDate(schedule.timezone, now()), last = addDays(today, schedule.daysAhead), soonest = now() + schedule.noticeMinutes * 60, fits = PARTS[part] || (() => true);
  const on = (day) => dayTimes(schedule, day).filter((slot) => slot.state === "open" && slot.start >= soonest && fits(slot));
  const shown = (slots) => slots.slice(0, limit).map((slot) => ({ id: slot.id, say: sayTime(slot) }));
  const facts = { today: spokenDate(today), todayDate: today, timezone: schedule.timezone, businessHours: hoursText(schedule.hours) };
  if (date) {
    if (!goodDate(date)) throw wrong("Give the date as YYYY-MM-DD.");
    if (date < today || date > last) return { ...facts, openings: [], note: date < today ? "That date is in the past." : `Appointments can be made until ${spokenDate(last)}.` };
    const found = on(date);
    if (found.length) return { ...facts, openings: shown(found), more: found.length > limit };
  }
  const found = [];
  for (let day = date || today; day <= last && found.length < limit; day = addDays(day, 1)) found.push(...on(day));
  return { ...facts, openings: shown(found), ...(date ? { note: `Nothing is open ${part ? `in the ${part} ` : ""}on ${spokenDate(date)}. These are the next open times.` } : found.length ? {} : { note: "Nothing is open." }) };
}
const findSlot = (schedule, id) => { const [date, time] = String(id || "").split("T"); return goodDate(date || "") ? dayTimes(schedule, date).find((slot) => slot.time === time) : null; };

// Checks and saves in one go, with nothing in between, so two callers can't get the same time.
export function book(schedule, { slot, name, phone, reason, callId }) {
  const who = words(name, 80), number = words(phone, 30), digits = number.replace(/\D/g, "");
  if (who.length < 2) return { ok: false, error: "name_missing" };
  if (digits.length < 7 || digits.length > 15) return { ok: false, error: "phone_missing" };
  const call = callId ? sha(`${schedule.id}:${callId}`) : null;
  if (call && db.prepare("SELECT COUNT(*) AS n FROM schedule_bookings WHERE schedule_id=? AND call_hash=?").get(schedule.id, call).n >= MAX_PER_CALL) return { ok: false, error: "too_many_this_call" };
  const found = findSlot(schedule, slot), today = localDate(schedule.timezone, now());
  if (!found || found.state !== "open" || found.start < now() + schedule.noticeMinutes * 60 || found.date > addDays(today, schedule.daysAhead)) return { ok: false, error: "not_open", ...openTimes(schedule, { limit: 4 }) };
  db.prepare("INSERT INTO schedule_bookings (id,schedule_id,start_at,end_at,name,phone,reason,call_hash,status,created_at) VALUES (?,?,?,?,?,?,?,?,'booked',?)")
    .run(randomUUID(), schedule.id, found.start, found.end, who, number, words(reason, 200), call, now());
  return { ok: true, booked: sayTime(found) };
}

// ---- The person's page, the voice agent's two questions, and the administrator's list ----

export function installSchedules(app, { express, database, audit, base, route, limit, Problem, prove, tenants }) {
  setScheduleStore(database);
  forgetOld();
  setInterval(forgetOld, 6 * 3600 * 1000).unref();
  const secure = base.startsWith("https:"), origin = new URL(base).origin;
  const answer = (work) => async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    try { res.json(await work(req, res)); } catch (error) {
      const known = error instanceof ScheduleProblem || error instanceof Problem;
      if (!known) console.error("[vodia-mcp] schedule request failed:", error?.message || error);
      res.status(known ? error.status : 500).json({ ok: false, error: known ? error.message : "Something went wrong. Try again." });
    }
  };

  // A device that opened a link. The cookie is only sent to this page's own routes and gives one calendar, nothing else.
  const device = (req) => {
    const raw = new RegExp(`(?:^|;\\s*)${COOKIE}=([\\w-]{20,})`).exec(req.get("cookie") || "")?.[1];
    const row = raw && db.prepare("SELECT * FROM schedule_devices WHERE session_hash=? AND expires_at>?").get(sha(raw), now());
    if (!row) throw new ScheduleProblem(401, "Open the link you were sent. If it no longer works, ask for a new one.");
    return { ...row, schedule: getSchedule(row.schedule_id) };
  };
  const page = express.Router();
  const own = (path, work) => page.post(path, answer((req, res) => {
    if (req.get("origin") !== origin) throw new ScheduleProblem(403, "Open this page from its own address and try again.");
    const me = device(req);
    if (req.get("x-schedule-csrf") !== me.csrf) throw new ScheduleProblem(403, "Refresh the page and try again.");
    return work(req, me, res);
  }));
  const week = (me, from) => {
    const { schedule } = me, today = localDate(schedule.timezone, now()), first = goodDate(String(from || "")) && from >= today && from <= addDays(today, 366) ? from : today;
    return { csrf: me.csrf, name: schedule.name, timezone: schedule.timezone, today, from: first, hours: schedule.hours, slotMinutes: schedule.slotMinutes,
      days: Array.from({ length: 7 }, (_, i) => addDays(first, i)).map((date) => ({ date, label: spokenDate(date), times: dayTimes(schedule, date).map((slot) => ({ id: slot.id, label: clock(slot.time), state: slot.state, past: slot.end <= now(), ...(slot.booking ? { booking: { id: slot.booking.id, name: slot.booking.name, phone: slot.booking.phone, reason: slot.booking.reason } } : {}) })) })) };
  };
  page.post("/open", answer((req, res) => {
    if (req.get("origin") !== origin) throw new ScheduleProblem(403, "Open this page from its own address and try again.");
    limit(req, "schedule-link", 30);
    const hash = sha(req.body?.token || ""), link = db.prepare("SELECT * FROM schedule_links WHERE token_hash=? AND expires_at>?").get(hash, now());
    if (!link) throw new ScheduleProblem(410, "This link has expired or was already used. Ask for a new one.");
    db.prepare("DELETE FROM schedule_links WHERE token_hash=?").run(hash);
    const raw = randomBytes(32).toString("base64url");
    db.prepare("INSERT INTO schedule_devices (session_hash,schedule_id,csrf,created_at,expires_at) VALUES (?,?,?,?,?)").run(sha(raw), link.schedule_id, randomBytes(24).toString("base64url"), now(), now() + DEVICE_DAYS * 86400);
    res.setHeader("Set-Cookie", `${COOKIE}=${raw}; Path=/schedule-api; Max-Age=${DEVICE_DAYS * 86400}; HttpOnly; SameSite=Strict${secure ? "; Secure" : ""}`);
    audit("schedule_device_added", { schedule: link.schedule_id });
    return { ok: true };
  }));
  page.get("/week", answer((req) => week(device(req), req.query?.from)));
  own("/busy", (req, me) => {
    const slot = findSlot(me.schedule, req.body?.id), busy = req.body?.busy === true;
    if (!slot) throw wrong("That time is not in the business hours.");
    if (busy && slot.state === "booked") throw new ScheduleProblem(409, "Someone is booked at that time. Cancel the appointment first.");
    db.prepare("DELETE FROM schedule_busy WHERE schedule_id=? AND start_at<? AND end_at>?").run(me.schedule.id, slot.end, slot.start);
    if (busy) db.prepare("INSERT INTO schedule_busy (id,schedule_id,start_at,end_at) VALUES (?,?,?,?)").run(randomUUID(), me.schedule.id, slot.start, slot.end);
    return week(me, req.body?.from);
  });
  own("/day", (req, me) => {
    const date = String(req.body?.date || ""), slots = goodDate(date) ? dayTimes(me.schedule, date) : [];
    if (!slots.length) throw wrong("There are no business hours on that day.");
    for (const slot of slots) db.prepare("DELETE FROM schedule_busy WHERE schedule_id=? AND start_at<? AND end_at>?").run(me.schedule.id, slot.end, slot.start);
    if (req.body?.busy === true) for (const slot of slots) if (slot.state !== "booked") db.prepare("INSERT INTO schedule_busy (id,schedule_id,start_at,end_at) VALUES (?,?,?,?)").run(randomUUID(), me.schedule.id, slot.start, slot.end);
    return week(me, req.body?.from);
  });
  own("/hours", (req, me) => {
    const hours = cleanHours(req.body?.hours);
    db.prepare("UPDATE schedules SET hours=? WHERE id=?").run(JSON.stringify(hours), me.schedule.id);
    audit("schedule_hours_changed", { schedule: me.schedule.id, by: "the person" });
    return week({ ...me, schedule: getSchedule(me.schedule.id) }, req.body?.from);
  });
  own("/cancel", (req, me) => {
    const done = db.prepare("UPDATE schedule_bookings SET status='cancelled' WHERE id=? AND schedule_id=? AND status='booked'").run(String(req.body?.id || ""), me.schedule.id);
    if (!done.changes) throw new ScheduleProblem(404, "That appointment was already cancelled.");
    audit("schedule_booking_cancelled", { schedule: me.schedule.id });
    return week(me, req.body?.from);
  });
  own("/sign-out", (_req, me, res) => { db.prepare("DELETE FROM schedule_devices WHERE session_hash=?").run(me.session_hash); res.setHeader("Set-Cookie", `${COOKIE}=; Path=/schedule-api; Max-Age=0; HttpOnly; SameSite=Strict${secure ? "; Secure" : ""}`); return { ok: true }; });
  page.use((_req, res) => res.status(404).json({ error: "Not found" }));
  app.use("/schedule-api", page);

  // The voice agent on the PBX. Its key opens one calendar, and neither answer says who is booked.
  const asked = new Map();
  const agentRoute = (path, most, work) => app.post(`/schedule-agent/${path}`, answer((req) => {
    const schedule = byAgentKey((req.get("authorization") || "").replace(/^Bearer /, ""));
    if (!schedule) { limit(req, "schedule-agent-key", 60); throw new ScheduleProblem(401, "This voice agent's calendar key is not valid."); }
    const key = `${path}:${schedule.id}`, recent = (asked.get(key) || []).filter((at) => at > now() - 600);
    if (recent.length >= most) throw new ScheduleProblem(429, "Too many requests.");
    asked.set(key, [...recent, now()]);
    return work(req, schedule);
  }));
  agentRoute("openings", 600, (req, schedule) => ({ ok: true, ...openTimes(schedule, { date: String(req.body?.date || ""), part: String(req.body?.part || "") }) }));
  agentRoute("book", 60, (req, schedule) => {
    const done = book(schedule, { slot: req.body?.slot, name: req.body?.name, phone: req.body?.phone, reason: req.body?.reason, callId: words(req.body?.callid, 200) });
    audit(done.ok ? "schedule_booked" : "schedule_not_booked", { schedule: schedule.id, tenant: schedule.tenant, ...(done.ok ? {} : { why: done.error }) });
    return done;
  });

  // The administrator: calendars and links. Appointments are not shown here, only how many there are.
  const all = async () => ({ schedules: listSchedules(), tenants: (await tenants()).names, days: LINK_DAYS });
  const known = (work) => { try { return work(); } catch (error) { if (error instanceof ScheduleProblem) throw new Problem(error.status, error.message); throw error; } };
  route("get", "/schedules", "admin", all);
  route("post", "/schedules", "admin", async (req, _res, who) => {
    const { names } = await tenants();
    if (!names.includes(String(req.body?.tenant || "").trim().toLowerCase())) throw new Problem(422, "Choose a tenant on this PBX.");
    const made = known(() => createSchedule(req.body, who.user.email));
    audit("schedule_created", { actor: `user:${who.user.id}`, schedule: made.id, tenant: made.tenant });
    return all();
  });
  route("post", "/schedules/:id/link", "admin", (req, _res, who) => {
    const schedule = known(() => getSchedule(req.params.id));
    prove(req, who, `schedule-link:${schedule.id}`);
    const token = randomBytes(32).toString("base64url");
    db.prepare("DELETE FROM schedule_links WHERE schedule_id=?").run(schedule.id);
    db.prepare("INSERT INTO schedule_links (token_hash,schedule_id,expires_at) VALUES (?,?,?)").run(sha(token), schedule.id, now() + LINK_DAYS * 86400);
    audit("schedule_link_made", { actor: `user:${who.user.id}`, schedule: schedule.id });
    return { link: `${base}/schedule#${token}`, name: schedule.name, days: LINK_DAYS }; // After "#" so it never reaches server logs.
  });
  route("post", "/schedules/:id/sign-out", "admin", async (req, _res, who) => {
    const schedule = known(() => getSchedule(req.params.id));
    for (const table of ["schedule_devices", "schedule_links"]) db.prepare(`DELETE FROM ${table} WHERE schedule_id=?`).run(schedule.id);
    audit("schedule_devices_signed_out", { actor: `user:${who.user.id}`, schedule: schedule.id });
    return all();
  });
  route("post", "/schedules/:id/remove", "admin", async (req, _res, who) => {
    const schedule = known(() => getSchedule(req.params.id));
    prove(req, who, `schedule-remove:${schedule.id}`);
    known(() => removeSchedule(schedule.id));
    audit("schedule_removed", { actor: `user:${who.user.id}`, schedule: schedule.id, tenant: schedule.tenant });
    return all();
  });

  app.use(["/schedule", "/schedule-assets"], (_req, res, next) => {
    res.setHeader("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
    res.setHeader("Referrer-Policy", "no-referrer"); res.setHeader("X-Robots-Tag", "noindex"); res.setHeader("Cache-Control", "no-cache");
    next();
  });
  app.get(["/schedule", "/schedule/"], (_req, res) => res.sendFile(join(WEB, "index.html"), { cacheControl: false }));
  app.use("/schedule-assets", express.static(WEB, { index: false, cacheControl: false }));
}
