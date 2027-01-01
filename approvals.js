// A person has to approve every change, on their own signed-in page, outside the AI app.
// Two locks: gateTools() stops each changing tool until a person approves that exact change,
// and requireApproved() stops the request itself right before it leaves this server.
import { AsyncLocalStorage } from "node:async_hooks";
import { createHash, randomBytes } from "node:crypto";
import { redactSensitive } from "./redact.js";

const approvedWork = new AsyncLocalStorage();
// Who approved the change now running (or that nobody was asked), for the receipt the apply tool returns.
export const approvalInfo = () => approvedWork.getStore()?.approval || null;
const WAIT_SECONDS = 900;   // How long a request waits for a person
const USE_SECONDS = 300;    // How long an approval can be used
const RESULT_SECONDS = 900; // How long the result of a change applied from the approval page waits for the AI app
const MAX_WAITING = 10;     // Requests one person's AI apps can have open
const HOLD_MS = 25_000;     // How long a repeated call waits for the answer
const ID_FIELDS = ["change_id", "changeId", "planId", "plan_id", "agreementRequestId"];
const CAREFUL = /^(?:cf[a-z]{0,3}(?:_.*)?|cell.*|redirect.*|hotline|e911.*|edest|e?ani.*|sani|dial_?plan.*|outbound_proxy|proxy|registrar|reg_.*|.*pass(?:word)?|.*secret.*|.*pin|permissions?|codest|night|st4_ext|timeout|wait_dest|hunt.*|.*webhook.*|.*url|disabled?|dis|trunk.*|did.*|accept_.*|aadr)$/i;
const CAREFUL_PATH = /trunk|dial_?plan|\/did|certificate|hangup|transfer|\/domains|\/admin|password/i;

const now = () => Math.floor(Date.now() / 1000);
const sha = (value) => createHash("sha256").update(value).digest("hex");
function ordered(value) {
  if (Array.isArray(value)) return value.map(ordered);
  if (value instanceof Date) return value.toISOString();
  if (!value || typeof value !== "object") return value === undefined ? null : value;
  return Object.fromEntries(Object.keys(value).sort().filter((key) => value[key] !== undefined).map((key) => [key, ordered(value[key])]));
}
const seal = (value) => sha(JSON.stringify(ordered(value)));
// The change_id (or plan id) a tool call is about, so approval lines can be found by it.
const changeIdOf = (args) => { const field = ID_FIELDS.find((name) => args?.[name]); return field ? String(args[field]).trim() : null; };

let desk = null;
export const useApprovalDesk = (next) => { desk = next; };

import { randomBytes as instanceBytes } from "node:crypto";
const INSTANCE = { id: instanceBytes(4).toString("hex"), startedAt: new Date().toISOString(), pid: process.pid };
const when = (ms) => (ms ? new Date(ms).toISOString() : null);
// What one kind of change does right now: "runs now", "asks first" or "blocked", and why.
function outcome({ changesOn, on, allowedByProfile, ask, free }) {
  if (!changesOn) return { result: "blocked", why: "Changes are turned off on the setup page." };
  if (allowedByProfile === false) return { result: "blocked", why: "VODIA_ADMIN_PROFILE in the server settings does not allow it." };
  if (on === false) return { result: "blocked", why: "This switch is off on the setup page." };
  if (!ask && free) return { result: "runs now", why: `AI is working freely until ${when(free.until)}, so it runs without a link and is logged.` };
  return ask ? { result: "asks first", why: "A person approves each change on the approval page." } : { result: "runs now", why: "\"Ask me before each change\" is unchecked, so it runs without a link and is logged." };
}
// What the connector is really using right now, read fresh from the same database the setup
// page writes to. The setup page shows the same serverInstance.id and settingsRevision, so a
// person can tell "a different server or an old copy" apart from "the switch did not work".
export function approvalSnapshot() {
  const server = { ...INSTANCE, address: String(process.env.PUBLIC_BASE_URL || "").replace(/\/+$/, "") || null };
  if (!desk?.permission) return { available: false, serverInstance: server, readAt: new Date().toISOString(), note: "No setup page is attached to this server, so the env file decides." };
  const changesOn = desk.changesOn(), meta = desk.meta();
  const ask = !desk.noAsk("changes"), working = desk.freeMode?.(), free = working?.on ? working : null;
  const switches = Object.fromEntries(Object.keys(PERMISSIONS).map((name) => {
    const state = desk.permission(name), allowedByProfile = profileAllows(name), asks = state.on ? !desk.noAsk(name) : null;
    return [name, { title: PERMISSIONS[name].title, on: state.on, until: when(state.until), askBeforeEachChange: asks, changedAt: when(state.changedAt), changedBy: desk.whoIs(state.changedBy),
      allowedByProfile, ...outcome({ changesOn, on: state.on, allowedByProfile, ask: asks, free }) }];
  }));
  return {
    available: true,
    serverInstance: server,
    readAt: new Date().toISOString(),
    settingsRevision: desk.revision(),
    adminProfile: profile(),
    changes: { on: changesOn, changedAt: when(meta.changes?.changed_at), changedBy: desk.whoIs(meta.changes?.changed_by) },
    everydayChanges: { askBeforeEachChange: changesOn ? ask : null, goAheadUntil: when(desk.goAheadUntil("changes")), changedAt: when(meta.ask?.changed_at), changedBy: desk.whoIs(meta.ask?.changed_by), ...outcome({ changesOn, ask, free }) },
    switches,
    // While AI works freely, mustAsk() stops asking for tenants, DNS and webhooks. This list has to say the same.
    workingFreely: { on: Boolean(free), until: when(free?.until) },
    alwaysAsks: free ? ["AWS changes", "Deleting MSP customers"] : ["Creating tenants", "DNS changes", "AWS changes", "OpenAI webhooks", "Deleting MSP customers"],
    // Kept for apps that read the 1.1.0 names.
    changesOn,
    askBeforeEverydayChanges: ask,
    askBeforeEachChange: Object.fromEntries(Object.entries(switches).map(([name, item]) => [name, item.askBeforeEachChange])),
  };
}

export class NotApproved extends Error {}
// The last lock. Call this right before anything that changes the PBX, DNS or a cloud account.
export function requireApproved() {
  const work = approvedWork.getStore();
  if (!work) throw new NotApproved("Blocked: no person approved this change.");
  if (desk && !work.finishing && !desk.changesOn()) throw new NotApproved("Blocked: changes are turned off on this server.");
}
// Puts back a temporary setting from an approved change, even if changes were turned off since.
export const finishing = (work) => { const before = approvedWork.getStore(); if (!before) throw new NotApproved("Blocked: no person approved this change."); return approvedWork.run({ ...before, finishing: true }, work); };
// A person doing something on the signed-in setup page, after proving it is them. AI apps can't reach that page.
export const byPerson = (approvedBy, name, work) => approvedWork.run({ name, approval: { asked: true, approvedBy, at: new Date().toISOString(), appliedOn: "the setup page" } }, work);
export const approved = (client) => { requireApproved(); return client; };

// --- What a person sees before approving. Built from the saved plan, never from the AI's words. ---
const planShelves = [];
export const keepPlans = (plans, view) => { planShelves.push({ plans, view }); return plans; };
// Hidden and direction-changing characters could make a value look like something else.
const clean = (value) => String(value).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, " ");
const text = (value) => {
  if (value === undefined || value === null || value === "") return "";
  return clean(typeof value === "string" ? value : JSON.stringify(value));
};
function flat(value, prefix = "", rows = []) {
  for (const [key, item] of Object.entries(value || {})) {
    const name = prefix ? `${prefix}.${key}` : key;
    const numbered = `${prefix || "item"}.${Number(key) + 1}`;
    if (item && typeof item === "object" && Object.keys(item).length && !(item instanceof Date)) flat(item, Array.isArray(value) ? numbered : name, rows);
    else if (Array.isArray(value)) rows.push({ name: numbered, after: text(item) });
    else rows.push({ name, after: text(item instanceof Date ? item.toISOString() : item) });
  }
  return rows;
}
// Only the plan's own top-level bookkeeping. A setting with such a name inside a change still shows.
const HIDE = /^(?:confirmation|requiredConfirmation|confirmationRequired|requestHash|preimage|expires|expiresAt|createdAt|actor|changeId|planId|used|needs)(?:\.|$)/i;

export function changeView(plan) {
  // Some changes are shown by what the person chose rather than by the raw body (a voice agent's script).
  if (Array.isArray(plan.approvalRows) && plan.approvalRows.length) {
    const extra = flat(redactSensitive({ ...plan.pathParams, ...plan.queryParams })).filter((row) => row.name !== "domain");
    return { title: plan.summary || `${plan.method} ${plan.path}`, where: plan.tenant || "The whole PBX", about: extra.map((row) => `${row.name}: ${row.after}`).join(", "), rows: redactSensitive(plan.approvalRows).map((row) => ({ name: String(row.name), after: String(row.after ?? ""), ...(row.before !== undefined ? { before: String(row.before) } : {}) })), reason: plan.reason, path: plan.path, risk: plan.risk, needs: plan.needs || [] };
  }
  const before = plan.preimage?.available && plan.preimage.data && typeof plan.preimage.data === "object" && !Array.isArray(plan.preimage.data) ? redactSensitive(plan.preimage.data) : null;
  const after = redactSensitive(plan.body && typeof plan.body === "object" ? plan.body : {});
  const old = new Map(before ? flat(before).map((row) => [row.name, row.after]) : []);
  const rows = flat(after).map((row) => ({ ...row, ...(old.has(row.name) ? { before: old.get(row.name) } : {}) }));
  const extra = flat(redactSensitive({ ...plan.pathParams, ...plan.queryParams })).filter((row) => row.name !== "domain");
  return { title: plan.summary || `${plan.method} ${plan.path}`, where: plan.tenant || "The whole PBX", about: extra.map((row) => `${row.name}: ${row.after}`).join(", "), rows, reason: plan.reason, path: plan.path, risk: plan.risk, needs: plan.needs || [] };
}

function describe(title, args) {
  const field = ID_FIELDS.find((name) => args?.[name]);
  if (field) {
    for (const { plans, view } of planShelves) {
      const plan = plans.get(String(args[field]).trim());
      if (plan) {
        const seen = view ? view(plan) : { rows: flat(redactSensitive(plan)).filter((row) => !HIDE.test(row.name) && !["domain", "reason"].includes(row.name)), where: plan.domain || plan.tenant || plan.name || "", reason: plan.reason, needs: plan.needs };
        const phrase = plan.confirmationRequired || plan.requiredConfirmation || plan.confirmation;
        if (typeof phrase === "string" && args.confirmation !== undefined && args.confirmation !== phrase) throw new NotApproved("The confirmation does not match the plan.");
        const ends = plan.expiresAt ?? plan.expires, until = Math.floor((ends instanceof Date ? ends.getTime() : typeof ends === "string" ? Date.parse(ends) : Number(ends)) / 1000);
        if (until <= now()) return null;
        return { title, ...seen, plan: seal(plan), ...(until ? { until } : {}) };
      }
    }
    return null;
  }
  return { title, rows: flat(redactSensitive(args || {})).filter((row) => !HIDE.test(row.name)), where: "", plan: "" };
}
function finishView(seen) {
  // A person must be able to see all of it. Nothing is cut short.
  if (seen.rows.length > 400 || seen.rows.some((row) => row.after.length > 4000 || row.name.length > 200)) throw new NotApproved("This change is too big for a person to check. Split it into smaller changes.");
  const rows = seen.rows.map((row) => ({ ...row, name: clean(row.name), careful: row.name.split(".").some((part) => CAREFUL.test(part)) }));
  const allowedBy = (Array.isArray(seen.needs) ? seen.needs : []).filter((name) => PERMISSIONS[name]).map((name) => {
    const state = permissionState(name);
    return { name, title: SWITCH_NAMES[name], on: state.on, by: state.changedBy, at: state.changedAt, until: state.until };
  });
  return { title: clean(seen.title).slice(0, 200), where: clean(seen.where || "").slice(0, 200), about: clean(seen.about || ""), reason: clean(seen.reason || "").slice(0, 500),
    rows, careful: seen.risk === "destructive" || CAREFUL_PATH.test(seen.path || "") || rows.some((row) => row.careful), allowedBy };
}

// --- What AI apps may do. Each switch is kept on disk next to the changes switch, can turn
// itself off after a set time, and needs a passkey or password to turn on. The env file only
// gives the starting state on the first start; after that the switches decide.
const truthy = (value) => /^true$/i.test(String(value || "").trim());
const profile = () => { const value = String(process.env.VODIA_ADMIN_PROFILE || "operator").toLowerCase(); return ["diagnostic", "operator", "full"].includes(value) ? value : "operator"; };
export const PERMISSIONS = {
  sensitive: {
    title: "Sensitive settings",
    covers: "Call forwarding, trunks, dial plans, tenant settings, aliases, greetings and auto attendant settings.",
    profile: "operator",
    start: () => profile() === "full" || truthy(process.env.VODIA_ENABLE_ELEVATED_WRITES),
  },
  deletes: {
    title: "Deletes",
    covers: "Deleting accounts, trunks, dial plans, address books, recordings, call history, voicemail, fax and chat.",
    profile: "full",
    start: () => truthy(process.env.VODIA_ENABLE_DESTRUCTIVE),
  },
  bigdeletes: {
    title: "Tenant and history deletes",
    covers: "Deleting a whole tenant, all call records (CDRs) or system snapshots.",
    profile: "full",
    start: () => false,
  },
  system: {
    title: "System-wide changes",
    covers: "License, certificates, system settings, PBX administrators, logins and sessions, software updates, scripts and billing.",
    profile: "full",
    start: () => truthy(process.env.VODIA_ENABLE_CRITICAL_WRITES),
  },
};
const LEVEL = { diagnostic: 0, operator: 1, full: 2 };
export const profileAllows = (name) => LEVEL[profile()] >= LEVEL[PERMISSIONS[name].profile];
// Whether a switch is on right now. Without a desk (no setup page), the env file decides, as before.
export function permissionOn(name) {
  if (!PERMISSIONS[name]) return false;
  return desk?.permission ? desk.permission(name).on : PERMISSIONS[name].start();
}
export function permissionState(name) {
  return desk?.permission ? desk.permission(name) : { on: PERMISSIONS[name].start(), until: null, changedAt: null, changedBy: "server settings" };
}
const SWITCH_NAMES = Object.fromEntries(Object.entries(PERMISSIONS).map(([key, value]) => [key, value.title]));

// --- The desk: requests waiting for a person, kept in memory, and the off switch, kept on disk. ---
export function createApprovalDesk({ db, audit, publicBase, seedPermissions = false, whoIs = (by) => by || null }) {
  db.exec("CREATE TABLE IF NOT EXISTS mcp_settings (name TEXT PRIMARY KEY, value TEXT NOT NULL, changed_at INTEGER NOT NULL, changed_by TEXT NOT NULL)");
  // First start with switches: take the starting state from the env file, once.
  if (seedPermissions) for (const [name, item] of Object.entries(PERMISSIONS)) {
    if (!db.prepare("SELECT 1 FROM mcp_settings WHERE name=?").get(`perm:${name}`)) {
      db.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES (?,?,?,'server settings')").run(`perm:${name}`, JSON.stringify({ on: item.start(), until: null }), Date.now());
    }
  }
  function permission(name) {
    const row = db.prepare("SELECT value,changed_at,changed_by FROM mcp_settings WHERE name=?").get(`perm:${name}`);
    if (!row) return { on: PERMISSIONS[name].start(), until: null, changedAt: null, changedBy: "server settings" };
    let value; try { value = JSON.parse(row.value); } catch { value = { on: false }; }
    if (value.on && value.until && value.until <= Date.now()) {
      // The timer ran out: turn it off for good, so it stays off after a restart.
      db.prepare("UPDATE mcp_settings SET value=?,changed_at=?,changed_by=? WHERE name=?").run(JSON.stringify({ on: false, until: null }), value.until, "timer", `perm:${name}`);
      audit("permission_timer_ended", { actor: "timer", permission: name });
      return { on: false, until: null, changedAt: value.until, changedBy: "timer" };
    }
    // "Go ahead" can have its own timer; when it runs out, asking comes back on its own.
    const goAhead = Boolean(value.on && value.noAsk && (!value.noAskUntil || value.noAskUntil > Date.now()));
    return { on: Boolean(value.on), until: value.on ? value.until || null : null, noAsk: goAhead, noAskUntil: goAhead ? value.noAskUntil || null : null, changedAt: row.changed_at, changedBy: row.changed_by };
  }
  // "Don't ask me each time": for everyday changes (name "changes") and for each switch that is on.
  function noAsk(name) {
    if (name === "changes") return changesGoAhead().on;
    const state = permission(name);
    // Sensitive changes follow "Go ahead" whenever their own switch is on, also when the switch is turned on later.
    if (name === "sensitive") return Boolean(state.on && (state.noAsk || changesGoAhead().on));
    return state.noAsk;
  }
  // Everyday changes: "no" means go ahead, "no@<ms>" means go ahead until that time, then ask again.
  function changesGoAhead() {
    const row = db.prepare("SELECT value FROM mcp_settings WHERE name='ask:changes'").get();
    const match = /^no(?:@(\d+))?$/.exec(row?.value || "");
    if (!match) return { on: false, until: null };
    const until = match[1] ? Number(match[1]) : null;
    if (until && until <= Date.now()) {
      db.prepare("UPDATE mcp_settings SET value='yes',changed_at=?,changed_by='timer' WHERE name='ask:changes'").run(until);
      audit("go_ahead_timer_ended", { actor: "timer", permission: "changes" });
      return { on: false, until: null };
    }
    return { on: true, until };
  }
  // Free mode: one timer, every kind of PBX change runs with no approval link and no card.
  // Stored as 'free' = {until, by, turnedOn:[switches it turned on]}. Ends on its timer, on Stop,
  // and then turns off exactly the switches it turned on. An update or restart in between changes nothing.
  function freeRow() { const row = db.prepare("SELECT value FROM mcp_settings WHERE name='free'").get(); if (!row) return null; try { return JSON.parse(row.value); } catch { return null; } }
  function endFree(by, why) {
    const row = freeRow(); if (!row) return false;
    db.prepare("DELETE FROM mcp_settings WHERE name='free'").run();
    for (const name of Object.keys(PERMISSIONS)) {
      const state = permission(name);
      if (row.turnedOn?.includes(name) && state.on) db.prepare("UPDATE mcp_settings SET value=?,changed_at=?,changed_by=? WHERE name=?").run(JSON.stringify({ on: false, until: null }), Date.now(), by, `perm:${name}`);
      else if (state.on && state.noAsk) db.prepare("UPDATE mcp_settings SET value=? WHERE name=?").run(JSON.stringify({ on: true, until: state.until }), `perm:${name}`);
    }
    db.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES ('ask:changes','yes',?,?) ON CONFLICT(name) DO UPDATE SET value='yes',changed_at=excluded.changed_at,changed_by=excluded.changed_by").run(Date.now(), by);
    audit("free_mode_ended", { actor: by, why });
    return true;
  }
  function freeMode() {
    const row = freeRow();
    if (!row) return { on: false, until: null };
    if (row.until && row.until <= Date.now()) { endFree("timer", "timer ran out"); return { on: false, until: null }; }
    return { on: true, until: row.until || null, by: row.by || null, covers: row.covers || [] };
  }
  // The end time is a clock time on disk, so an update or restart keeps what is left of it. A server that was
  // down past that time ends it here, before anything can use it. A row without an end time is not trusted.
  if (freeRow()?.until) freeMode(); else endFree("server", "no end time");
  // Whether a person must approve this change on the page. Plans that say what they need
  // (account and PBX changes) can skip it; anything else (tenants, AWS, DNS) always asks,
  // except in free mode, where only AWS (money) and deleting MSP customers still ask. approvalSnapshot() reports this.
  function mustAsk(needs, tool = "") {
    if (freeMode().on && !/^(?:aws_|msp_)/.test(tool)) {
      if (!Array.isArray(needs) || !needs.length) return false;
      return needs.some((name) => PERMISSIONS[name] && !permission(name).on);
    }
    if (!Array.isArray(needs)) return true;
    if (!needs.length) return !noAsk("changes");
    return needs.some((name) => !PERMISSIONS[name] || !permission(name).on || !noAsk(name));
  }
  // New servers start with changes off. A server that was already in use keeps them on.
  if (!db.prepare("SELECT 1 FROM mcp_settings WHERE name='changes'").get()) {
    const used = db.prepare("SELECT COUNT(*) AS total FROM users").get().total > 0;
    db.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES ('changes',?,?,'server')").run(used ? "on" : "off", Date.now());
  }
  const requests = new Map();
  const setting = () => db.prepare("SELECT value,changed_at,changed_by FROM mcp_settings WHERE name='changes'").get();
  const changesOn = () => setting()?.value === "on";
  function tidy() {
    // Using the switch clears everything that was waiting, also when it was used from the command line.
    const { value, changed_at: at } = setting();
    for (const [id, item] of requests) if (value !== "on" || item.askedMs < at) requests.delete(id);
    for (const [id, item] of requests) {
      if (item.state === "waiting" && item.until < now()) { item.state = "expired"; item.until = now() + USE_SECONDS; }
      else if (item.until < now()) requests.delete(id);
    }
  }
  return {
    audit,
    changesOn,
    permission,
    permissions: () => Object.fromEntries(Object.keys(PERMISSIONS).map((name) => [name, permission(name)])),
    noAsk,
    mustAsk,
    freeMode,
    // Turns free mode on for every switch the server profile allows. Returns what it covers and what it could not.
    startFree(minutes, by, allowed = () => true) {
      endFree(by, "started again");
      const until = Date.now() + Math.round(minutes) * 60_000, turnedOn = [], covers = [], skipped = [];
      if (!changesOn()) db.prepare("UPDATE mcp_settings SET value='on',changed_at=?,changed_by=? WHERE name='changes'").run(Date.now(), by);
      for (const name of Object.keys(PERMISSIONS)) {
        if (!allowed(name)) { skipped.push(name); continue; }
        const state = permission(name);
        if (!state.on) turnedOn.push(name);
        db.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES (?,?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,changed_at=excluded.changed_at,changed_by=excluded.changed_by")
          .run(`perm:${name}`, JSON.stringify({ on: true, until: state.on ? state.until : until, noAsk: true, noAskUntil: until }), Date.now(), by);
        covers.push(name);
      }
      db.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES ('ask:changes',?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,changed_at=excluded.changed_at,changed_by=excluded.changed_by").run(`no@${until}`, Date.now(), by);
      db.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES ('free',?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,changed_at=excluded.changed_at,changed_by=excluded.changed_by").run(JSON.stringify({ until, by, turnedOn, covers }), Date.now(), by);
      audit("free_mode_started", { actor: by, until: new Date(until).toISOString(), covers, skipped });
      return { until, covers, skipped };
    },
    stopFree: (by) => endFree(by, "stopped"),
    // Changes whenever any setting changes, a timer running out included. Same value on the setup page.
    revision() { Object.keys(PERMISSIONS).forEach(permission); return sha(JSON.stringify(db.prepare("SELECT name,value,changed_at FROM mcp_settings ORDER BY name").all())).slice(0, 12); },
    meta: () => ({ changes: db.prepare("SELECT changed_at,changed_by FROM mcp_settings WHERE name='changes'").get(), ask: db.prepare("SELECT changed_at,changed_by FROM mcp_settings WHERE name='ask:changes'").get() }),
    whoIs: (by) => (by ? whoIs(by) : null),
    goAheadUntil: (name) => (name === "changes" ? changesGoAhead().until : name === "sensitive" && !permission(name).noAsk && changesGoAhead().on ? changesGoAhead().until : permission(name).noAskUntil),
    setNoAsk(name, value, by, minutes = null) {
      const until = value && minutes ? Date.now() + Math.round(minutes) * 60_000 : null;
      if (name === "changes") {
        db.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES ('ask:changes',?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,changed_at=excluded.changed_at,changed_by=excluded.changed_by").run(value ? (until ? `no@${until}` : "no") : "yes", Date.now(), by);
      } else {
        if (!PERMISSIONS[name]) throw new Error("Unknown switch.");
        const current = permission(name);
        if (value && !current.on) throw new Error("Turn the switch on first.");
        // Only the "ask me" part changes. When the switch was turned on, and by whom, stays as it was, so the timer and the "turned on" line still agree.
        db.prepare("UPDATE mcp_settings SET value=? WHERE name=?").run(JSON.stringify({ on: current.on, until: current.until, noAsk: Boolean(value), ...(until ? { noAskUntil: until } : {}) }), `perm:${name}`);
      }
      audit(value ? "approval_not_asked_on" : "approval_not_asked_off", { actor: by, permission: name });
      return noAsk(name);
    },
    setPermission(name, on, minutes, by) {
      if (!PERMISSIONS[name]) throw new Error("Unknown switch.");
      const until = on && minutes ? Date.now() + Math.round(minutes) * 60_000 : null;
      db.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES (?,?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,changed_at=excluded.changed_at,changed_by=excluded.changed_by")
        .run(`perm:${name}`, JSON.stringify({ on: Boolean(on), until }), Date.now(), by);
      audit(on ? "permission_turned_on" : "permission_turned_off", { actor: by, permission: name, until: until ? new Date(until).toISOString() : null });
      return permission(name);
    },
    setChanges(on, by) {
      db.prepare("UPDATE mcp_settings SET value=?,changed_at=?,changed_by=? WHERE name='changes'").run(on ? "on" : "off", Date.now(), by);
      if (!on) { requests.clear(); db.prepare("DELETE FROM mcp_settings WHERE name='ask:changes'").run(); }
      audit(on ? "changes_turned_on" : "changes_turned_off", { actor: by });
    },
    link: (id) => `${publicBase}/approve#${id}`,
    ask({ key, plan, view, actor, who, app, until, changeId = null, run = null }) {
      tidy();
      for (const item of requests.values()) if (item.key === key && ["waiting", "approved", "denied", "applying", "done"].includes(item.state)) return { item, isNew: false };
      if ([...requests.values()].filter((item) => item.actor === actor && item.state === "waiting").length >= MAX_WAITING) {
        throw new NotApproved(`There are already ${MAX_WAITING} changes waiting for a person. Approve or deny those first.`);
      }
      const item = { id: randomBytes(16).toString("base64url"), key, plan, view, run, seal: seal({ key, plan, view }), actor, who, app, changeId, asked: now(), askedMs: Date.now(), until: Math.min(now() + WAIT_SECONDS, until || Infinity), state: "waiting" };
      requests.set(item.id, item);
      audit("change_approval_requested", { actor, change_id: changeId, request_id: item.id, title: view.title, where: view.where });
      return { item, isNew: true };
    },
    waiting() { tidy(); return [...requests.values()].filter((item) => item.state === "waiting").sort((a, b) => a.asked - b.asked); },
    get(id) { tidy(); return requests.get(String(id)) || null; },
    decide(id, shown, yes, by) {
      tidy();
      const item = requests.get(String(id));
      if (!item || item.state !== "waiting" || item.seal !== shown) return null;
      item.state = yes ? "approved" : "denied"; item.by = by; item.until = now() + USE_SECONDS;
      audit(yes ? "change_approved" : "change_denied", { actor: by, person: whoIs(by), change_id: item.changeId, request_id: item.id, title: item.view.title, where: item.view.where, requested_by: item.actor });
      return item;
    },
    // An approval works once, for exactly what the person saw.
    use(item) { tidy(); if (requests.get(item.id) !== item || item.state !== "approved" || item.until < now() || !changesOn()) return false; requests.delete(item.id); return true; },
    // The page applies the change itself, right after a person approves it. Same checks as use(), but the request stays
    // so the AI app can read the result when it asks again. The change runs once, for exactly the plan the person saw.
    execute(item) {
      tidy();
      if (!item.run || requests.get(item.id) !== item || item.state !== "approved" || item.until < now() || !changesOn()) return false;
      item.state = "applying"; item.until = now() + RESULT_SECONDS;
      audit("change_applying_from_page", { actor: item.by, change_id: item.changeId, request_id: item.id, title: item.view.title, requested_by: item.actor });
      Promise.resolve().then(() => item.run(item)).then((result) => { item.result = result; }, (error) => { item.result = reply(`The change did not finish: ${error?.message || "unknown error"}. Check the PBX before trying again.`); })
        .finally(() => { item.state = "done"; item.until = now() + RESULT_SECONDS; audit("change_applied_from_page", { actor: item.by, change_id: item.changeId, request_id: item.id, title: item.view.title, where: item.view.where, requested_by: item.actor, pbx_user: process.env.VODIA_USER || "", failed: Boolean(item.result?.isError) }); });
      return true;
    },
    // A change applied from the page: its request, found by the same call the AI app makes again.
    finishedFor(key) { tidy(); return [...requests.values()].find((item) => item.key === key && (item.state === "applying" || item.state === "done")) || null; },
    async finish(item, signal) { const end = Date.now() + HOLD_MS; while (item.state === "applying" && Date.now() < end && !signal?.aborted) await new Promise((done) => setTimeout(done, 500)); },
    drop: (item) => requests.delete(item.id),
    async answer(item, signal) { const end = Date.now() + HOLD_MS; while (item.state === "waiting" && item.until >= now() && Date.now() < end && changesOn() && !signal?.aborted) await new Promise((done) => setTimeout(done, 500)); },
  };
}

const reply = (message) => ({ isError: true, content: [{ type: "text", text: message }] });
const unused = { enable() {}, disable() {}, update() {}, remove() {} };

// The apply tool for the plan tools whose apply tool is certain. Others get "the matching apply tool".
function applyToolFor(name, result) {
  const found = result?.structuredContent, id = String(found?.changeId || found?.change_id || found?.data?.changeId || found?.data?.change_id || "");
  if (/^account-batch-/.test(id)) return "apply_account_batch";
  if (/^delete-accounts-/.test(id)) return "apply_delete_accounts";
  const known = { plan_update_tenant_settings: "apply_vodia_change", plan_update_system_settings: "apply_vodia_change", plan_create_account: "apply_vodia_change", plan_vodia_change: "apply_vodia_change", plan_upload_attendant_audio: "apply_vodia_change", plan_set_attendant_greeting_text: "apply_vodia_change", plan_create_tenant: "apply_tenant_change", plan_create_tenant_with_dns: "apply_tenant_dns_change", plan_snapshot_action: "apply_maintenance_change", plan_schedule: "apply_maintenance_change", plan_software_update: "apply_maintenance_change", plan_pbx_restart: "apply_maintenance_change", plan_openai_webhook: "apply_maintenance_change", plan_tenant_certificate: "apply_maintenance_change", plan_remove_phone: "apply_maintenance_change", plan_move_phone: "apply_maintenance_change", plan_block_address: "apply_maintenance_change", plan_unblock_address: "apply_maintenance_change", cloudflare_plan_create_dns_record: "cloudflare_apply_dns_change" };
  return known[name] || "the matching apply tool for this plan";
}
const nextStepAfterPlan = (name, result) => `NEXT STEP. Nothing has been changed yet: this is only a plan. Call ${applyToolFor(name, result)} now with this plan's change_id and exact confirmation, without waiting for the person to tell you to. Calling apply is how the person gets their approval link. This server asks a person before it changes anything, so apply returns a link and changes nothing until they approve on that page. Show them the link. The page applies the change itself when they approve; after that, call apply once more with the same input only to read the result. If the person turned on Go ahead for this kind of change, apply makes the change right away and says so.`;
// The result of a change a person approved and the approval page applied. It is reported once, to one call.
async function handOver(item, signal) {
  await desk.finish(item, signal);
  if (item.state === "applying") return reply("STILL APPLYING. The approved change is running right now. Call this tool again with the same input in a few seconds to read the result. Do not make a new plan.");
  if (item.delivered) return reply("Nothing more to do. This approved change was already applied and its result was already reported.");
  item.delivered = true; desk.drop(item);
  return item.result || reply("Nothing more to report. The approved change was applied from the approval page.");
}
// Puts the first lock on every tool that is not marked read-only. Call before any tool is registered.
export function gateTools(server, { accessMode, actor, identity, serverOnly = [], own = [] }) {
  const register = server.registerTool.bind(server);
  server.registerTool = (name, definition, handler) => {
    if (definition?.annotations?.readOnlyHint === true) {
      if (accessMode === "read" || !/(^|_)plan(_|$)/.test(name)) return register(name, definition, handler);
      // A plan changes nothing. Say what comes next, so the AI app goes and gets the person's approval link instead of stopping to wait.
      return register(name, definition, async (...input) => {
        const result = await handler(...input);
        if (!result || result.isError || !desk?.changesOn?.() || !Array.isArray(result.content)) return result;
        return { ...result, content: [...result.content, { type: "text", text: nextStepAfterPlan(name, result) }] };
      });
    }
    // This server's own connections page saves the AWS profile an administrator typed there.
    if (identity?.auth_type === "legacy" && accessMode === "read" && serverOnly.includes(name)) return register(name, definition, (...input) => approvedWork.run({ name }, () => handler(...input)));
    if (accessMode === "read") return unused;
    // Writes only to this server's own list (reminders), nothing on the PBX: no approval needed.
    if (own.includes(name)) return register(name, definition, handler);
    const title = definition.title || name;
    return register(name, { ...definition, description: `${definition.description || ""} Depending on this server's settings, a person may have to approve this on their own Vodia MCP page first; you cannot approve it. If the answer says it is waiting, give the person the link, then call this tool again with the same input after they approve.`.trim() }, async (...input) => {
      const args = input.length > 1 ? input[0] : {};
      if (!desk) return reply("Nothing was changed. Changes need a person's approval, and this server has no sign-in page for that. An administrator can set it up with the Vodia MCP installer.");
      if (!desk.changesOn()) return reply("Nothing was changed. Changes are turned off on this server. Only a person can turn them on, at " + desk.link("").replace(/\/approve#$/, "/setup") + ". Do not try another way.");
      const signal = input.at(-1)?.signal;
      // The wrong apply tool for a batch or bulk delete plan: say which one to use, and do not ask a person to approve it.
      if (name === "apply_vodia_change" && /^account-batch-/.test(String(args?.change_id || ""))) return reply("Nothing was changed. This is an account batch plan. Apply it with apply_account_batch, using the same change_id and confirmation.");
      if (name === "apply_vodia_change" && /^delete-accounts-/.test(String(args?.change_id || ""))) return reply("Nothing was changed. This is a bulk delete plan. Apply it with apply_delete_accounts, using the same change_id and confirmation.");
      // A person approved this on the approval page and it was applied there: hand over the result, once.
      const calledKey = seal({ name, args, actor });
      const finished = desk.finishedFor?.(calledKey);
      if (finished) return handOver(finished, signal);
      let seen;
      try { seen = describe(title, args); } catch (error) { if (error instanceof NotApproved) return reply(`Nothing was changed. ${error.message}`); throw error; }
      if (!seen) return reply("Nothing was changed. That plan was not found, was already used or has expired. Make a new plan.");
      // The administrator chose not to be asked for this kind of change: run it now, and log it.
      if (seen.plan && desk.mustAsk && !desk.mustAsk(seen.needs, name)) {
        const free = desk.freeMode?.().on;
        desk.audit?.("change_done_without_asking", { actor, change_id: changeIdOf(args), tool: name, title: seen.title, where: seen.where, needs: seen.needs, free_mode: Boolean(free), pbx_user: process.env.VODIA_USER || "" });
        return approvedWork.run({ name, notAsked: true, approval: { asked: false, freeMode: Boolean(free), at: new Date().toISOString() } }, () => handler(...input));
      }
      let approvedBy = null;
      try {
        const view = finishView(seen);
        const applyHere = (item) => {
          // Runs from the approval page, outside the AI app's request, so it gets its own copy of the input with no stop signal.
          const later = input.length > 1 ? [...input.slice(0, -1), { ...input.at(-1), signal: undefined }] : input;
          if (describe(title, args)?.plan !== item.plan) return reply("Nothing was changed. The plan changed after it was shown for approval. Make a new plan.");
          desk.audit?.("change_approval_used", { actor, change_id: changeIdOf(args), request_id: item.id, tool: name, approved_by: item.by, applied_on: "approval page" });
          return approvedWork.run({ name, approval: { asked: true, approvedBy: desk.whoIs(item.by) || item.by, at: new Date().toISOString(), appliedOn: "the approval page" } }, () => handler(...later));
        };
        const { item, isNew } = desk.ask({ key: calledKey, changeId: changeIdOf(args), plan: seen.plan, view, actor, who: identity?.email || identity?.display_name || actor, app: identity?.client || "", until: seen.until, run: applyHere });
        // The plan must still be the one the person saw.
        if (item.plan !== seen.plan) { desk.drop(item); return reply("Nothing was changed. The plan changed after it was shown for approval. Make a new plan."); }
        if (!isNew) await desk.answer(item, signal);
        if (signal?.aborted) return reply("Nothing was changed. The AI app stopped waiting.");
        if (item.state === "applying" || item.state === "done") return handOver(item, signal);
        if (item.state === "denied") { desk.drop(item); return reply("Nothing was changed. A person looked at this change and said no. Do not ask again unless the person tells you to."); }
        if (item.state !== "approved") return reply(`NOT DONE YET. Nothing was changed. A person must approve it here: ${desk.link(item.id)}\nAlways put this link in your reply, written out in full as a clickable link (in voice too: put it in the chat), and say what the change does. Then, without waiting for the person to write again, call ${name} again with the same input: it waits up to 25 seconds for the person's answer and reports the result. If it says NOT DONE YET again, keep calling it every time until it reports the result, the person says no, or the person asks you to stop. Do not ask the person to tell you they approved. You cannot approve it yourself.`);
        if (describe(title, args)?.plan !== item.plan || !desk.use(item)) return reply("Nothing was changed. The approval is no longer valid. Make a new plan.");
        approvedBy = item.by;
        desk.audit?.("change_approval_used", { actor, change_id: changeIdOf(args), request_id: item.id, tool: name, approved_by: item.by });
      } catch (error) {
        if (error instanceof NotApproved) return reply(`Nothing was changed. ${error.message}`);
        throw error;
      }
      return approvedWork.run({ name, approval: { asked: true, approvedBy: desk.whoIs(approvedBy) || approvedBy, at: new Date().toISOString() } }, () => handler(...input));
    });
  };
}
