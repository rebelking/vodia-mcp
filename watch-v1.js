// PBX trouble watch. Every minute the server reads the PBX on its own and looks for trouble an
// administrator wants to hear about before a customer calls: a trunk that stops registering or answering,
// and phones that lose their registration. It only reads. When something goes wrong (or comes back) it
// raises an event, which becomes an alert email, a card in the AI app and a note on the next tool answer.
//
// Rules:
// - The first look only learns what is normal. Nothing is reported for it.
// - A trunk is down when it is switched on, is a registering or OPTIONS trunk, and its status is not 2xx.
//   It must be down on two looks in a row before it is reported, so a single slow answer is not an alert.
// - A phone (SIP registration, not an app push token) that was registered and is gone on two looks in a
//   row is reported, unless the watch list (watch-list-v1.js) says to skip it or to wait longer. When 3 or more phones of one tenant go at once, that is one "many phones" alert.
// - Call quality: each new call record is rated from its RTCP-XR report (MOS, packet loss, jitter, delay).
//   An extension or trunk with 2 or more bad-sounding calls within an hour is reported.
// - When a reported problem clears, a "back to normal" event is raised.

import { rateCall } from "./quality-v1.js";

const DEFAULT_EVERY_MS = 60 * 1000; // a problem shows on two looks in a row, so it is reported within about 2 minutes
const QUALITY_WINDOW_MS = 60 * 60 * 1000; // bad calls are counted over the last hour
const QUALITY_MIN_CALLS = 2; // this many bad calls on one extension or trunk in that hour is a problem
const QUALITY_MAX_FETCH = 25; // call records read per tenant per check
const KEEP_EVENTS = 200;

const state = {
  started: false,
  lastCheck: null,
  lastError: null,
  checks: 0,
  open: new Map(), // id -> issue
  events: [], // newest first
};

const rowsOf = (data) => Array.isArray(data) ? data : Array.isArray(data?.data) ? data.data : data && typeof data === "object" ? Object.values(data) : [];
const trunkWatched = (trunk) => String(trunk?.disabled ?? "") !== "true" && /^(register|options)$/i.test(String(trunk?.type ?? ""));
const trunkUp = (trunk) => /^2\d\d\b/.test(String(trunk?.status1 ?? "").trim());
const phoneRows = (rows) => rows.filter((row) => row && row.adr && !row.event && row.user);
const phoneKey = (row) => `${row.user}|${row.username || row.ua || ""}`;
const phoneName = (row) => `extension ${row.user}${row.ua ? ` (${String(row.ua).split(/\s+/).slice(0, 2).join(" ")})` : ""}`;

// What one look at the PBX found, per tenant: trunks that are down, and the phones registered now.
export function readTenant(trunks, registrations) {
  const down = rowsOf(trunks).filter(trunkWatched).filter((trunk) => !trunkUp(trunk))
    .map((trunk) => ({ id: String(trunk.id ?? trunk.name), name: String(trunk.name || trunk.id), status: String(trunk.status1 || "no answer").slice(0, 80) }));
  const phones = new Map(phoneRows(rowsOf(registrations)).map((row) => [phoneKey(row), phoneName(row)]));
  return { down, phones };
}

// Compares two looks in a row with the previous ones and returns the issues that are open now.
// memory keeps what each tenant looked like before; it is changed in place.
export function compare(memory, domain, look, rules = () => ({ alert: true, waitMs: 0 }), now = Date.now()) {
  const seen = memory.get(domain) || { first: true, phones: new Map(), missing: new Map(), trunkMiss: new Map() };
  const issues = [];
  // Trunks: down twice in a row.
  const nowDown = new Set(look.down.map((t) => t.id));
  for (const trunk of look.down) {
    const misses = (seen.trunkMiss.get(trunk.id) || 0) + 1;
    seen.trunkMiss.set(trunk.id, misses);
    if (misses >= 2 && !seen.first) issues.push({ id: `trunk:${domain}:${trunk.id}`, kind: "trunk", domain, title: `Trunk ${trunk.name} is down`, detail: `Status: ${trunk.status}`, account: trunk.name });
  }
  for (const id of [...seen.trunkMiss.keys()]) if (!nowDown.has(id)) seen.trunkMiss.delete(id);
  // Phones: registered before, gone twice in a row.
  if (!seen.first) {
    for (const [key, name] of seen.phones) {
      if (look.phones.has(key)) { seen.missing.delete(key); continue; }
      const entry = seen.missing.get(key) || { name, misses: 0, since: now };
      entry.misses += 1;
      seen.missing.set(key, entry);
    }
    for (const key of [...seen.missing.keys()]) if (look.phones.has(key)) seen.missing.delete(key);
    // Gone on two looks in a row, and long enough for the watch list: a phone that must never alert is skipped,
    // and a phone with a wait is only reported once it has been gone that long.
    const gone = [...seen.missing.entries()].filter(([key, entry]) => {
      if (entry.misses < 2) return false;
      const rule = rules(domain, key.split("|")[0]);
      return rule.alert && now - entry.since >= rule.waitMs;
    });
    if (gone.length >= 3) {
      issues.push({ id: `phones:${domain}`, kind: "phones", domain, title: `${gone.length} phones lost registration`, detail: gone.slice(0, 10).map(([, entry]) => entry.name).join(", ") + (gone.length > 10 ? ", ..." : ""), account: null });
    } else {
      for (const [key, entry] of gone) issues.push({ id: `phone:${domain}:${key}`, kind: "phone", domain, title: `Phone lost registration: ${entry.name}`, detail: "It was registered before and has not registered again.", account: key.split("|")[0] });
    }
  }
  // Remember phones that are registered now, plus the ones still missing (so they are watched until they return).
  const remembered = new Map(look.phones);
  for (const [key, entry] of seen.missing) remembered.set(key, entry.name);
  seen.phones = remembered;
  seen.first = false;
  memory.set(domain, seen);
  return issues;
}

// Call quality: new call records since the last look are rated; an extension or trunk with 2 or more
// bad-sounding calls in the last hour is a problem until an hour passes without one.
// memory keeps the newest record id seen and the bad calls of the last hour.
export function compareQuality(memory, domain, calls, newestId, now = Date.now()) {
  const seen = memory.get(domain) || { lastId: null, bad: [] };
  const issues = [];
  if (seen.lastId !== null) {
    for (const call of calls) {
      if (!call.bad) continue;
      for (const leg of call.legs.filter((l) => l.bad)) seen.bad.push({ at: now, target: leg.target, kind: leg.kind, name: leg.name, mos: leg.mos, why: leg.why, from: call.from, to: call.to });
    }
  }
  seen.bad = seen.bad.filter((entry) => now - entry.at < QUALITY_WINDOW_MS);
  const byTarget = new Map();
  for (const entry of seen.bad) byTarget.set(entry.target, [...(byTarget.get(entry.target) || []), entry]);
  for (const [target, list] of byTarget) {
    if (list.length < QUALITY_MIN_CALLS) continue;
    const mos = list.map((e) => e.mos).filter((v) => typeof v === "number" && v > 0);
    const reasons = [...new Set(list.flatMap((e) => e.why.map((w) => w.replace(/[0-9.]+/, "").trim())))];
    issues.push({ id: `quality:${domain}:${target}`, kind: "quality", domain, title: `Poor call quality on ${target}`, detail: `${list.length} bad-sounding calls in the last hour${mos.length ? `, worst MOS ${Math.min(...mos)}` : ""} (${reasons.join(", ")}).`, account: list[0].name });
  }
  if (newestId !== null && newestId !== undefined) seen.lastId = newestId;
  memory.set(domain, seen);
  return issues;
}

function record(event) {
  state.events.unshift(event);
  if (state.events.length > KEEP_EVENTS) state.events.length = KEEP_EVENTS;
}

// Applies the issues found in one round: new ones open, missing ones close. Returns the events raised.
export function settle(open, found, now = new Date()) {
  const raised = [];
  const ids = new Set(found.map((issue) => issue.id));
  for (const issue of found) {
    if (open.has(issue.id)) { open.get(issue.id).lastSeen = now.toISOString(); continue; }
    const opened = { ...issue, since: now.toISOString(), lastSeen: now.toISOString() };
    open.set(issue.id, opened);
    raised.push({ type: "trouble", at: now.toISOString(), ...opened });
  }
  for (const [id, issue] of [...open]) {
    if (ids.has(id)) continue;
    open.delete(id);
    // A phone that is now counted in a "many phones" outage did not come back: no all-clear for it.
    if (issue.kind === "phone" && ids.has(`phones:${issue.domain}`)) {
      raised.push({ type: "joined", at: now.toISOString(), ...issue, detail: "It is now part of a bigger outage on this tenant." });
      continue;
    }
    const minutes = Math.max(1, Math.round((now - new Date(issue.since)) / 60000));
    const detail = `Back to normal after about ${minutes} minute${minutes === 1 ? "" : "s"}. While it was down: ${issue.detail}`;
    raised.push({ type: "recovered", at: now.toISOString(), ...issue, detail, title: issue.title.replace(/ is down$/, " is back").replace(/^Phone lost registration: /, "Phone registered again: ").replace(/ phones lost registration$/, " phones: registrations are back").replace(/^Poor call quality on /, "Call quality is good again on ") });
  }
  return raised;
}

// What the AI app and the setup page are shown.
export function troubleNow() {
  return {
    watching: state.started,
    lastCheck: state.lastCheck,
    lastError: state.lastError,
    open: [...state.open.values()].sort((a, b) => String(a.since).localeCompare(String(b.since))),
    recent: state.events.slice(0, 20),
  };
}

// Starts the watch. readPbx(operationId, { pathParams }) returns the PBX answer (data). onEvent gets each
// trouble/recovered event; onRecord gets those and "joined" ones, for the outage history. domains() returns the tenant names to watch.
export function startPbxWatch({ readPbx, domains, onEvent, onRecord, audit = () => {}, rules, everyMs = Number(process.env.VODIA_WATCH_EVERY_MS) || DEFAULT_EVERY_MS }) {
  if (state.started || process.env.VODIA_WATCH === "off") return { stop() {}, checkNow: async () => troubleNow() };
  state.started = true;
  const memory = new Map(), qualityMemory = new Map();
  let running = false;
  // New call records since the last look, rated for quality. The first look only notes where to start.
  async function newCalls(domain) {
    const list = await readPbx("get_rest_domain_domain_cdrs_1", { pathParams: { domain }, queryParams: { page: 1, size: 50 } });
    const rows = rowsOf(list).filter((row) => row && row.id !== undefined);
    const newest = rows.reduce((max, row) => Math.max(max, Number(row.id) || 0), 0) || null;
    const lastId = qualityMemory.get(domain)?.lastId ?? null;
    if (lastId === null) return { calls: [], newest };
    const fresh = rows.filter((row) => Number(row.id) > lastId).slice(0, QUALITY_MAX_FETCH);
    const calls = [];
    for (const row of fresh) {
      try { calls.push(rateCall(await readPbx("get_rest_domain_domain_cdr", { pathParams: { domain }, queryParams: { id: row.id } }))); } catch {}
    }
    return { calls, newest };
  }
  async function checkNow() {
    if (running) return troubleNow();
    running = true;
    try {
      const found = [];
      for (const domain of await domains()) {
        try {
          const [trunks, registrations] = await Promise.all([
            readPbx("get_rest_domain_domain_domain_trunks", { pathParams: { domain } }),
            readPbx("get_rest_domain_domain_registrations", { pathParams: { domain } }),
          ]);
          found.push(...compare(memory, domain, readTenant(trunks, registrations), rules));
          try {
            const { calls, newest } = await newCalls(domain);
            found.push(...compareQuality(qualityMemory, domain, calls, newest));
          } catch (error) {
            audit("pbx_watch_quality_failed", { domain, reason: String(error?.message || error).slice(0, 200) });
          }
        } catch (error) {
          // One tenant that cannot be read must not hide the others.
          audit("pbx_watch_tenant_failed", { domain, reason: String(error?.message || error).slice(0, 200) });
        }
      }
      for (const event of settle(state.open, found)) {
        record(event);
        try { onRecord?.(event); } catch {}
        if (event.type === "joined") continue;
        audit(event.type === "trouble" ? "pbx_trouble" : "pbx_recovered", { domain: event.domain, title: event.title });
        try { onEvent?.(event); } catch {}
      }
      state.lastCheck = new Date().toISOString();
      state.lastError = null;
      state.checks += 1;
    } catch (error) {
      state.lastError = String(error?.message || error).slice(0, 200);
    } finally { running = false; }
    return troubleNow();
  }
  const first = setTimeout(() => { checkNow().catch(() => {}); }, 15_000); first.unref?.();
  const timer = setInterval(() => { checkNow().catch(() => {}); }, everyMs); timer.unref?.();
  return { stop() { clearTimeout(first); clearInterval(timer); state.started = false; }, checkNow };
}

// For tests.
export function resetPbxWatch() { state.started = false; state.lastCheck = null; state.lastError = null; state.checks = 0; state.open.clear(); state.events.length = 0; }
