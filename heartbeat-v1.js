// The outside check: who tells the administrator when this server itself goes quiet?
//
// This server calls an address at a monitoring service every minute. When the calls stop, the service sends its own alert,
// by its own way. So it also works when this whole machine, its internet or its power is gone, and it needs no open port.
// Any "heartbeat" or "dead man's switch" service with an address to call will do, such as Healthchecks.io or Uptime Kuma.
//
// A call means "I am looking after your PBX", not just "the program runs": it is held back when the watches stopped looking
// or when the last alerts could not be delivered. A PBX that does not answer is no reason: this server tells that itself.
//
// Whoever has the address can fake a sign of life, so it is a secret: kept on this server, never shown or logged again.
// Nothing about the PBX is sent, only the call itself.
const MIN = 60_000, NAME = "outside_check";
export const PAUSE_MINUTES = 10;
export class HeartbeatProblem extends Error {}
const clean = (value, max = 160) => String(value ?? "").replace(/[\u0000-\u001f\u007f<>]+/g, " ").trim().slice(0, max);

export function readAddress(value, ownHost = "") {
  let url; try { url = new URL(String(value ?? "").trim()); } catch { throw new HeartbeatProblem("Paste the whole address from the service. It starts with https://"); }
  if (url.protocol !== "https:") throw new HeartbeatProblem("The address has to start with https://");
  if (url.username || url.password || url.href.length > 500) throw new HeartbeatProblem("This is not an address this server can call.");
  const host = url.hostname.toLowerCase();
  if (host === String(ownHost).toLowerCase() || host === "localhost" || /^127\.|^\[::1\]$/.test(host)) throw new HeartbeatProblem("This address is on this server. When the server goes down, the check goes down with it. Use a service somewhere else.");
  if (url.pathname === "/" && !url.search) throw new HeartbeatProblem("This is the service's home page. Copy the address of your check, the long one with a code in it.");
  if (/\/(fail|start|log)\/?$/.test(url.pathname)) throw new HeartbeatProblem("This address reports a failure or a start. Copy the plain one, without the last word.");
  url.hash = ""; return url.href;
}

// watch: { watching, lastCheck, lastError }. alerts: newest first, { channel, outcome, at }. Gives the reason to stay quiet, or "".
export function reasonToHold({ watch, pbxDown, lookedAt, alerts, startedAt, now }) {
  const old = (at, minutes) => now - Math.max(Number(at) || 0, startedAt) > minutes * MIN;
  if (!watch?.watching) return "the PBX watch is not running";
  if (old(lookedAt, 6)) return "the watch on the PBX itself stopped looking";
  if (!pbxDown && !watch.lastError && old(Date.parse(watch.lastCheck || "") || 0, 10)) return "the phone and trunk watch stopped looking";
  const last = new Map(); for (const item of alerts || []) if (item.outcome !== "skipped" && !last.has(item.channel)) last.set(item.channel, item);
  if (last.size && [...last.values()].every((item) => item.outcome === "failed" || item.outcome === "no_phone")) return "the last alerts could not be delivered";
  return "";
}

export function createHeartbeat({ db, ownHost = "", state, audit = () => {}, call = fetch, now = () => Date.now() }) {
  db.exec("CREATE TABLE IF NOT EXISTS mcp_settings (name TEXT PRIMARY KEY, value TEXT NOT NULL, changed_at INTEGER NOT NULL, changed_by TEXT NOT NULL)");
  const startedAt = now(), live = { lastOk: null, problem: "", since: null, held: "", pausedUntil: 0 };
  const load = () => { try { return JSON.parse(db.prepare("SELECT value FROM mcp_settings WHERE name=?").get(NAME)?.value || "null"); } catch { return null; } };
  const fresh = () => Object.assign(live, { lastOk: null, problem: "", since: null, held: "", pausedUntil: 0 });

  // "" when the service took it, otherwise why not. The address is never part of the answer.
  async function send(address) {
    try {
      const reply = await call(address, { method: "GET", redirect: "error", signal: AbortSignal.timeout(10_000), headers: { "user-agent": "vodia-mcp" } });
      const text = String(await reply.text().catch(() => "")).slice(0, 300);
      if (!reply.ok) return `the service answered ${reply.status}`;
      if (/not found/i.test(text) || /"ok"\s*:\s*false/.test(text)) return "the service does not know this address";
      return "";
    } catch (error) { return error?.name === "TimeoutError" ? "the service did not answer in time" : "the service could not be reached"; }
  }
  const done = (problem) => { if (problem) { live.since ??= now(); if (live.problem !== problem) audit("outside_check_failed", { reason: problem }); } else Object.assign(live, { lastOk: now(), since: null }); live.problem = problem; };

  async function save(value, by) {
    const address = readAddress(value, ownHost), problem = await send(address);
    if (problem) throw new HeartbeatProblem(`Not saved: ${problem}. Check the address and try again.`);
    db.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES (?,?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,changed_at=excluded.changed_at,changed_by=excluded.changed_by").run(NAME, JSON.stringify({ address }), now(), clean(by, 120));
    fresh(); done(""); audit("outside_check_saved", { by: clean(by, 120), service: new URL(address).hostname }); return view();
  }
  function remove(by) { db.prepare("DELETE FROM mcp_settings WHERE name=?").run(NAME); fresh(); audit("outside_check_removed", { by: clean(by, 120) }); return view(); }
  // A real test: quiet for ten minutes, so the service has to raise its alert. Then it goes on by itself.
  function pause(by) { if (!load()) throw new HeartbeatProblem("Save an address first."); live.pausedUntil = now() + PAUSE_MINUTES * MIN; audit("outside_check_test", { by: clean(by, 120), minutes: PAUSE_MINUTES }); return view(); }
  function view() {
    const saved = load(), iso = (at) => at ? new Date(at).toISOString() : null;
    return { on: Boolean(saved), service: saved ? new URL(saved.address).hostname : "", lastOk: iso(live.lastOk), problem: live.problem, since: iso(live.since), held: live.held, pausedUntil: live.pausedUntil > now() ? iso(live.pausedUntil) : null };
  }
  let busy = false;
  async function tick() {
    const saved = load(); if (!saved || busy || live.pausedUntil > now()) return false;
    busy = true;
    try {
      let held; try { held = reasonToHold({ ...state(), startedAt, now: now() }); } catch { held = "this server could not check itself"; }
      if (held !== live.held) { audit(held ? "outside_check_held" : "outside_check_resumed", { reason: held }); live.held = held; }
      if (held) return false;
      const problem = await send(saved.address);
      if (load()?.address === saved.address) done(problem);
      return !problem;
    } finally { busy = false; }
  }
  // For the morning briefing: only what needs somebody.
  function need() {
    if (!load()) return null;
    if (live.held) return { title: "The outside check is being told something is wrong", text: `Because ${live.held}.` };
    return live.problem && now() - live.since > 15 * MIN ? { title: "The outside check is not getting through", text: `${live.problem.charAt(0).toUpperCase()}${live.problem.slice(1)}. See Alerts on the setup page.` } : null;
  }
  function start({ everyMs = Number(process.env.VODIA_HEARTBEAT_EVERY_MS) || MIN } = {}) { const timer = setInterval(() => tick().catch(() => {}), everyMs); timer.unref?.(); return { stop: () => clearInterval(timer) }; }
  return { save, remove, pause, view, need, tick, start };
}
