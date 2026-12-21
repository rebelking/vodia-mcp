// Watch list for the PBX trouble watch. It decides which phones raise an alert and how long a phone may be
// gone before it does.
//
//   phones   "all"    every phone that was registered and is gone raises an alert (how the watch always worked)
//            "listed" only the phones on the list below raise an alert
//   wait     extra minutes a phone may be gone before the alert (0 = the usual two looks, about 2 minutes)
//   listed   phones that must stay up, each with its own wait if it needs one
//   ignored  phones that never raise an alert, such as one that goes off every night
//   speed    "normal" looks every minute: an alert comes 1 to 2 minutes after the PBX loses a phone
//            "fast"   looks every 30 seconds and again 10 seconds after a phone goes missing: 10 to 40 seconds
//   quiet    null, or { from, to, zone }: a daily time, such as a nightly restart, when new phone and trunk
//            alerts are held. What is still down when it ends is reported then.
//   sendTo   where alerts go: "phone" (the Vodia MCP phone app, the default), "email", or "both"
//
// The list belongs to the administrator: it is saved from the setup page (after a passkey or password), and
// AI apps can only read it. A tenant of "*" means the same extension number on every tenant.
import { chmodSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

export const MAX_ENTRIES = 200;
export const MAX_WAIT_MINUTES = 24 * 60;
const DOMAIN = /^(\*|[A-Za-z0-9]([A-Za-z0-9.-]{0,253}[A-Za-z0-9])?)$/;
const EXTENSION = /^[A-Za-z0-9._+-]{1,32}$/;

export class WatchListProblem extends Error { constructor(message) { super(message); this.status = 422; } }

export const EMPTY = Object.freeze({ phones: "all", wait: 0, listed: [], ignored: [], sendTo: "phone", speed: "normal", quiet: null });
export const SEND_TO = ["phone", "email", "both"];

const minutes = (value, label) => {
  if (value === undefined || value === null || value === "") return undefined;
  const number = Number(value);
  if (!Number.isInteger(number) || number < 0 || number > MAX_WAIT_MINUTES) throw new WatchListProblem(`${label} must be a whole number of minutes from 0 to ${MAX_WAIT_MINUTES}.`);
  return number;
};

function entries(list, label, withWait) {
  if (list === undefined) return [];
  if (!Array.isArray(list)) throw new WatchListProblem(`${label} must be a list.`);
  if (list.length > MAX_ENTRIES) throw new WatchListProblem(`${label} can hold up to ${MAX_ENTRIES} phones.`);
  const seen = new Set(), out = [];
  for (const item of list) {
    const domain = String(item?.domain ?? "").trim().toLowerCase(), extension = String(item?.extension ?? "").trim();
    if (!DOMAIN.test(domain)) throw new WatchListProblem(`"${String(item?.domain ?? "").slice(0, 60)}" is not a tenant name. Use the tenant's domain, or * for every tenant.`);
    if (!EXTENSION.test(extension)) throw new WatchListProblem(`"${String(item?.extension ?? "").slice(0, 40)}" is not an extension number.`);
    const key = `${domain}|${extension}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const row = { domain, extension };
    if (withWait) { const wait = minutes(item?.wait, `The wait for extension ${extension}`); if (wait !== undefined) row.wait = wait; }
    out.push(row);
  }
  return out;
}

const CLOCK = /^([01]\d|2[0-3]):[0-5]\d$/;
function quietTime(value) {
  if (value === undefined || value === null || value === false) return null;
  const from = String(value.from ?? ""), to = String(value.to ?? ""), zone = String(value.zone || "UTC");
  if (!CLOCK.test(from) || !CLOCK.test(to)) throw new WatchListProblem("Enter when the quiet time starts and ends, such as 23:55 and 00:10.");
  if (from === to) throw new WatchListProblem("The quiet time must end at a different time than it starts.");
  try { new Intl.DateTimeFormat("en-US", { timeZone: zone }); } catch { throw new WatchListProblem(`"${zone.slice(0, 60)}" is not a time zone.`); }
  return { from, to, zone };
}

// True while the daily quiet time runs. It may cross midnight. The end minute itself is no longer quiet.
export function isQuiet(policy, now = Date.now()) {
  const quiet = policy?.quiet;
  if (!quiet) return false;
  const clock = new Intl.DateTimeFormat("en-GB", { timeZone: quiet.zone, hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).format(now);
  return quiet.from < quiet.to ? clock >= quiet.from && clock < quiet.to : clock >= quiet.from || clock < quiet.to;
}

// Checks what an administrator sent and returns the clean list. Throws WatchListProblem in plain words.
export function clean(input) {
  const body = input && typeof input === "object" ? input : {};
  const phones = body.phones === undefined ? "all" : body.phones;
  if (phones !== "all" && phones !== "listed") throw new WatchListProblem('Choose "all phones" or "only the phones on the list".');
  const listed = entries(body.listed, "The list", true), ignored = entries(body.ignored, "The never-alert list", false);
  const both = listed.find((row) => ignored.some((other) => other.domain === row.domain && other.extension === row.extension));
  if (both) throw new WatchListProblem(`Extension ${both.extension} is on the list and on the never-alert list. Pick one.`);
  if (phones === "listed" && !listed.length) throw new WatchListProblem('"Only the phones on the list" needs at least one phone on the list.');
  const sendTo = body.sendTo === undefined ? "phone" : body.sendTo;
  if (!SEND_TO.includes(sendTo)) throw new WatchListProblem('Send alerts to the phone app, email, or both.');
  const speed = body.speed === undefined ? "normal" : body.speed;
  if (speed !== "normal" && speed !== "fast") throw new WatchListProblem('Choose "normal" or "fast".');
  return { phones, wait: minutes(body.wait, "The wait") ?? 0, listed, ignored, sendTo, speed, quiet: quietTime(body.quiet) };
}

const matches = (row, domain, extension) => (row.domain === "*" || row.domain === String(domain).toLowerCase()) && row.extension === String(extension);

// What the watch does with one phone: { alert, waitMs, listed }. An exact tenant beats "*".
export function ruleFor(policy, domain, extension) {
  const list = policy || EMPTY;
  if (list.ignored.some((row) => matches(row, domain, extension))) return { alert: false, waitMs: 0, listed: false, why: "never alert" };
  const hit = list.listed.filter((row) => matches(row, domain, extension)).sort((a, b) => (a.domain === "*") - (b.domain === "*"))[0];
  if (list.phones === "listed" && !hit) return { alert: false, waitMs: 0, listed: false, why: "not on the list" };
  return { alert: true, waitMs: (hit?.wait ?? list.wait) * 60000, listed: Boolean(hit), why: hit ? "on the list" : "every phone" };
}

// The same words for a person: used by the setup page and the AI tool.
export function describe(policy) {
  const list = policy || EMPTY;
  const wait = list.wait ? `after ${list.wait} minute${list.wait === 1 ? "" : "s"}` : list.speed === "fast" ? "after about 10 to 40 seconds" : "after about 2 minutes";
  const who = list.phones === "listed" ? `Only the ${list.listed.length} phone${list.listed.length === 1 ? "" : "s"} on the list raise an alert, ${wait}.` : `Every phone that was registered and is gone raises an alert, ${wait}.`;
  const to = { phone: "Alerts go to the phone app.", email: "Alerts go by email.", both: "Alerts go to the phone app and by email." }[list.sendTo || "phone"];
  const quiet = list.quiet ? ` Quiet every day from ${list.quiet.from} to ${list.quiet.to} (${list.quiet.zone}): alerts wait until it ends.` : "";
  return `${list.ignored.length ? `${who} ${list.ignored.length} phone${list.ignored.length === 1 ? " is" : "s are"} never alerted.` : who} ${to}${quiet}`;
}

let current = null;

// Opens the saved list (or starts with the usual behaviour) and returns what the watch and the setup page use.
export function createWatchList({ file, audit = () => {} }) {
  let policy = EMPTY;
  try { policy = clean(JSON.parse(readFileSync(file, "utf8"))); } catch (error) {
    if (error?.code !== "ENOENT") audit("watch_list_unreadable", { reason: String(error?.message || error).slice(0, 120) });
  }
  const api = {
    get: () => policy,
    view: () => ({ ...policy, summary: describe(policy) }),
    rule: (domain, extension) => ruleFor(policy, domain, extension),
    fast: () => policy.speed === "fast",
    quiet: (now) => isQuiet(policy, now),
    save(input, actor) {
      const next = clean(input);
      mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
      const temp = `${file}.tmp`;
      writeFileSync(temp, JSON.stringify(next, null, 2), { mode: 0o600 });
      chmodSync(temp, 0o600);
      renameSync(temp, file);
      const before = policy;
      policy = next;
      audit("watch_list_saved", { actor, sendTo: next.sendTo, speed: next.speed, quiet: next.quiet ? `${next.quiet.from}-${next.quiet.to} ${next.quiet.zone}` : "off", phones: next.phones, wait: next.wait, listed: next.listed.length, ignored: next.ignored.length, before: { phones: before.phones, wait: before.wait, listed: before.listed.length, ignored: before.ignored.length } });
      return api.view();
    },
  };
  current = api;
  return api;
}

// For the AI tool: read only.
export const watchListView = () => (current || { view: () => ({ ...EMPTY, summary: describe(EMPTY) }) }).view();
export function resetWatchList() { current = null; }
