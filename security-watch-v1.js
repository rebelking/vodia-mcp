// The security watch: who is knocking on the PBX, who it blocked, and which signed-in devices are somewhere unexpected.
//
// What it reads, all without changing anything:
//   the access list    the addresses the PBX blocks or allows right now. A short block lasts 10 seconds, so it looks every 5.
//   the block history  the PBX's own record of blocks, for the ones between two looks and from before this server watched
//   the connections    how often each address connected, blocked or not
//   the login history  web sign-ins that worked, with how many failed before them
//   the registrations  every signed-in phone, app and browser (handed over by the trouble watch, which reads them anyway)
// Each address gets its country and network (geo-v1.js) and what the PBX knows about it: a customer's phone, a trunk,
// an administrator, or nobody. A blocked customer is a different problem from a blocked attacker.
//
// Comments, device names and account names in these lists can be written by strangers. They are cut and cleaned, and only ever shown.
import { threatText } from "./threat-v1.js";
import { addressOf, inRange, isPrivate, locate, geoStatus, countryText } from "./geo-v1.js";

const HOUR = 3_600_000, DAY = 24 * HOUR, KEEP_DAYS = 90, KEEP_ROWS = 50_000;
const SAME_ATTACK_MS = HOUR; // the same address, blocked again for the same reason within an hour, is one row that counts up
const NEW_PER_HOUR = 5; // more new addresses than this in an hour become one alert
const PERSISTENT = 10; // blocked this often within one row: it keeps coming back
const DEVICE_AGAIN_MS = 7 * DAY, KNOWN_AGAIN_MS = 6 * HOUR;

export class SecurityProblem extends Error {}
const clean = (value, max = 120) => String(value ?? "").replace(/[\u0000-\u001f\u007f<>`]+/g, " ").replace(/\s+/g, " ").trim().slice(0, max);
const plural = (count, one, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;
const list = (items, max = 3) => items.length > max ? `${items.slice(0, max).join(", ")} and ${items.length - max} more` : items.join(", ");
const REGULAR = 30; // connections in the last day, from which a stranger is looked up
const place = (row) => [countryText(row), row.network].filter(Boolean).join(", ");

// The kind of traffic, in words. The PBX counts LDAP and CSTA as web traffic too.
export function trafficOf(type) {
  const name = String(type || "").toLowerCase();
  return { http: "Web", https: "Web", udp: "SIP over UDP", tcp: "SIP over TCP/TLS", tls: "SIP over TLS", sip: "SIP" }[name] || (name ? clean(name, 20) : "Unknown");
}
export function reasonOf(comment) {
  const text = clean(comment, 100);
  return /^connections?$/i.test(text) ? "too many connections without signing in" : text || "no reason given";
}

const rowsOf = (data) => Array.isArray(data) ? data : Array.isArray(data?.data) ? data.data : data && typeof data === "object" ? Object.values(data) : [];
const yes = (value) => String(value) === "true";

// The access list, sorted into what the PBX blocked by itself, what a person set, and the trunks it lets in.
export function readAccess(data) {
  const blocked = [], manual = [], trunks = [];
  for (const row of rowsOf(data)) {
    const ip = addressOf(row?.adr); if (!ip) continue;
    const item = { ip, mask: Number(row.mask ?? 32), port: Number(row.port) || 0, type: String(row.type || "").toLowerCase(), seconds: Number(row.duration) || 0, comment: clean(row.comment) };
    if (item.type === "manual") manual.push({ ...item, allow: yes(row.enabled) });
    else if (!yes(row.enabled)) blocked.push(item);
    else if (/^Trunk\b/i.test(item.comment)) trunks.push({ ...item, name: item.comment.replace(/^Trunk\s*/i, "") });
  }
  return { blocked, manual, trunks };
}

// The PBX's own record of blocks: {"type":"conn","local":"1.2.3.4:443","remote":"5.6.7.8","duration":20,"attempts":100,"time":"1798704698.45"}
export function readHistory(rows) {
  return rowsOf(rows).map((row) => {
    const port = Number((/:(\d+)$/.exec(String(row?.local || "")) || [])[1]) || 0, conn = /^conn/i.test(String(row?.type || ""));
    return { ip: addressOf(row?.remote), at: Number(row?.time) * 1000, seconds: Number(row?.duration) || 0, attempts: Number(row?.attempts) || 0, port, traffic: port === 5060 || port === 5061 ? "SIP" : port ? "Web" : "Unknown", reason: conn ? reasonOf("connection") : reasonOf(row?.type) };
  }).filter((row) => row.ip && row.at > 0).sort((a, b) => a.at - b.at);
}
// The connection record: {"local":"1.2.3.4:443","remote":"5.6.7.8","count":6,"time":"311220261006"} is 6 connections at 10:06 on 31-12-2026, PBX time.
export function readConnections(rows) {
  const byIp = new Map(); let from = "", to = "";
  for (const row of rowsOf(rows)) {
    const ip = addressOf(row?.remote), count = Number(row?.count) || 0, t = /^(\d\d)(\d\d)(\d{4})(\d\d)(\d\d)$/.exec(String(row?.time || "")); if (!ip || !count) continue;
    const at = t ? `${t[3]}-${t[2]}-${t[1]} ${t[4]}:${t[5]}` : "", port = Number((/:(\d+)$/.exec(String(row.local || "")) || [])[1]) || 0;
    const item = byIp.get(ip) || { ip, connections: 0, busiest: 0, last: "", ports: [] };
    item.connections += count; item.busiest = Math.max(item.busiest, count); if (at > item.last) item.last = at; if (port && !item.ports.includes(port)) item.ports.push(port);
    byIp.set(ip, item); if (at && (!from || at < from)) from = at; if (at > to) to = at;
  }
  return { from, to, addresses: [...byIp.values()].sort((a, b) => b.connections - a.connections) };
}

// One signed-in device. A phone that signs in with a MAC address as its user name got its settings from this PBX.
export function readDevices(domain, data) {
  return rowsOf(data).filter((row) => row && row.adr && row.user && !row.event).map((row) => {
    const mac = /^[0-9a-f]{12}$/i.test(String(row.username || "")) ? String(row.username).toUpperCase() : "", ua = clean(row.ua, 80), contact = String(row.contact || "");
    const kind = /;wrtc=true\b/i.test(contact) || /^(?:Chrome|Firefox|Safari|Edg|Edge)\//i.test(ua) ? "browser" : /vodia/i.test(ua) ? "app" : "phone";
    return { domain, user: clean(row.user, 40), ua, ip: addressOf(row.adr), transport: (/^(\w+):/.exec(String(row.adr)) || [])[1]?.toUpperCase() || "", kind, provisioned: Boolean(mac), mac };
  }).filter((row) => row.ip);
}
const deviceText = (device) => `extension ${device.user} on ${device.domain}`;

// The countries that share a dialing code. +1 is shared by many, and the PBX only stores the code.
const DIAL = { 1: "US CA PR VI GU AS MP DO JM TT BB BS BM KY AG AI DM GD KN LC MS SX TC VC VG", 7: "RU KZ", 20: "EG", 27: "ZA", 30: "GR", 31: "NL", 32: "BE", 33: "FR", 34: "ES", 351: "PT", 352: "LU", 353: "IE", 354: "IS", 358: "FI", 36: "HU", 370: "LT", 371: "LV", 372: "EE", 380: "UA", 385: "HR", 386: "SI", 39: "IT VA", 40: "RO", 41: "CH LI", 420: "CZ", 421: "SK", 43: "AT", 44: "GB GG JE IM", 45: "DK", 46: "SE", 47: "NO SJ", 48: "PL", 49: "DE", 51: "PE", 52: "MX", 54: "AR", 55: "BR", 56: "CL", 57: "CO", 58: "VE", 60: "MY", 61: "AU", 62: "ID", 63: "PH", 64: "NZ", 65: "SG", 66: "TH", 81: "JP", 82: "KR", 84: "VN", 86: "CN", 852: "HK", 853: "MO", 886: "TW", 90: "TR", 91: "IN", 92: "PK", 94: "LK", 966: "SA", 971: "AE", 972: "IL", 974: "QA" };
export const countriesOfCode = (code) => (DIAL[String(code ?? "").replace(/\D/g, "")] || "").split(" ").filter(Boolean);

const DEFAULTS = { alerts: "all", countries: [], failures: 10 };
export function checkSettings(input) {
  const alerts = String(input?.alerts ?? DEFAULTS.alerts);
  if (!["all", "serious", "off"].includes(alerts)) throw new SecurityProblem("Choose which security alerts you want.");
  const countries = [...new Set((Array.isArray(input?.countries) ? input.countries : String(input?.countries ?? "").split(/[\s,;]+/)).map((code) => String(code).trim().toUpperCase()).filter(Boolean))];
  if (countries.length > 100 || countries.some((code) => !/^[A-Z]{2}$/.test(code))) throw new SecurityProblem("Use two-letter country codes, such as US, CA, DO.");
  const failures = Number(input?.failures ?? DEFAULTS.failures);
  if (!Number.isInteger(failures) || failures < 1 || failures > 1000) throw new SecurityProblem("Failed sign-ins must be a whole number from 1 to 1000.");
  return { alerts, countries, failures };
}

let current = null, news = []; // news: the alerts of the last hour, for the next answer in the AI app
export function createSecurityWatch({ db, audit = () => {}, threats = null, onAlert = () => {}, now = () => Date.now() }) {
  db.exec(`CREATE TABLE IF NOT EXISTS security_events (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, ip TEXT NOT NULL, type TEXT NOT NULL, reason TEXT NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL,
      count INTEGER NOT NULL, longest INTEGER NOT NULL, country TEXT NOT NULL, network TEXT NOT NULL, known TEXT NOT NULL, detail TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS security_events_last ON security_events (last); CREATE INDEX IF NOT EXISTS security_events_ip ON security_events (ip, last);
    CREATE TABLE IF NOT EXISTS security_places (ip TEXT PRIMARY KEY, who TEXT NOT NULL, last INTEGER NOT NULL) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS security_state (name TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID`);
  const get = db.prepare("SELECT value FROM security_state WHERE name=?"), put = db.prepare("INSERT INTO security_state (name,value) VALUES (?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value");
  const load = (name, other) => { try { return JSON.parse(get.get(name)?.value ?? "null") ?? other; } catch { return other; } };
  const recent = db.prepare("SELECT * FROM security_events WHERE kind=? AND ip=? AND type=? AND reason=? AND last>=? ORDER BY last DESC LIMIT 1");
  const insert = db.prepare("INSERT INTO security_events (kind,ip,type,reason,first,last,count,longest,country,network,known,detail) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)");
  const again = db.prepare("UPDATE security_events SET last=?, count=count+1, longest=MAX(longest,?), known=? WHERE id=?");
  let settings = { ...DEFAULTS, ...load("settings", {}) }, told = load("told", {}), lastLogin = load("lastLogin", null);
  let access = { blocked: [], manual: [], trunks: [] }, active = new Map(), devices = new Map(), logins = [], tenants = new Map(), fresh = [];
  let status = { watching: false, lastCheck: null, lastError: null, history: false }, started = load("started", null), hits = load("hits", []), early = [], lastHistory = load("lastHistory", null), tries = load("tries", {}), self = [], connections = { from: "", to: "", addresses: [] };
  if (!started) { started = now(); put.run("started", JSON.stringify(started)); }

  // Where its phones were in the last 30 days. A customer whose phones are off tonight is no stranger.
  const placed = new Map(), place30 = db.prepare("INSERT INTO security_places (ip,who,last) VALUES (?,?,?) ON CONFLICT(ip) DO UPDATE SET who=excluded.who,last=excluded.last");
  function usedBy(ip) {
    const who = known(ip); if (who.yes) return who.text;
    const was = db.prepare("SELECT who, last FROM security_places WHERE ip=? AND last>=?").get(ip, now() - 30 * DAY);
    return was ? `${was.who}, last seen there ${new Date(was.last).toISOString().slice(0, 10)}` : "";
  }
  // Everything this PBX knows about an address.
  function known(ip) {
    const phones = [...devices.values()].flat().filter((device) => device.ip === ip), trunks = access.trunks.filter((row) => inRange(ip, row.ip, row.mask));
    const people = [...new Set(logins.filter((row) => row.ip === ip && row.ok).map((row) => row.account))], rules = access.manual.filter((row) => inRange(ip, row.ip, row.mask));
    const parts = [phones.length && list([...new Set(phones.map(deviceText))]), trunks.length && `trunk ${list([...new Set(trunks.map((row) => row.name))])}`, people.length && `web sign-in ${list(people)}`, self.includes(ip) && "this Vodia MCP server", rules.some((row) => row.allow) && "allowed by hand on the access list"].filter(Boolean);
    return { yes: parts.length > 0, text: parts.join("; "), phones, trunks: [...new Set(trunks.map((row) => row.name))], people, rules };
  }
  // One alert for one thing, again only after a while. Alerts are stored before they are sent, so a restart doesn't repeat them.
  function alert(level, key, quietMs, title, detail, domain = "") {
    if (settings.alerts === "off" || (settings.alerts === "serious" && level !== "serious")) return false;
    if (told[key] && now() - told[key] < quietMs) return false;
    told = Object.fromEntries(Object.entries({ ...told, [key]: now() }).filter(([, at]) => now() - at < 8 * DAY).slice(-5000)); put.run("told", JSON.stringify(told));
    audit("pbx_security_alert", { title, detail, domain });
    news = [...news.filter((item) => now() - item.at < HOUR), { id: `${key}@${now()}`, at: now(), level, title, detail }].slice(-50);
    try { onAlert({ type: "trouble", at: new Date(now()).toISOString(), since: new Date(now()).toISOString(), id: `security:${key}`, kind: "security", domain, title, detail, account: null }); } catch {}
    return true;
  }
  function record(kind, ip, type, reason, seconds, extra = {}) {
    const at = now(), where = locate(ip), who = known(ip), row = recent.get(kind, ip, type, reason, at - SAME_ATTACK_MS);
    if (row) { again.run(at, seconds, who.text, row.id); return { ...row, count: row.count + 1, isNew: false, where, who }; }
    const seenBefore = Boolean(db.prepare("SELECT 1 FROM security_events WHERE kind=? AND ip=? LIMIT 1").get(kind, ip));
    insert.run(kind, ip, type, reason, at, at, 1, seconds, where.country, where.network, who.text, JSON.stringify(extra));
    return { count: 1, isNew: true, seenBefore, where, who };
  }

  function sawAccess(data) {
    const next = readAccess(data), before = active; access = next; active = new Map();
    for (const row of next.blocked) {
      const key = `${row.ip}|${row.port}|${row.type}|${row.comment}`, was = before.get(key);
      active.set(key, row.seconds);
      // The time left counts down. When it went up, the PBX blocked the address again.
      if (was !== undefined && row.seconds <= was) continue;
      early = early.filter((item) => now() - item.at <= PAIR_MS);
      if (take(early, row.ip, now())) continue; // the PBX's record was read just before this look
      seenLive(row.ip);
      const traffic = trafficOf(row.type), reason = reasonOf(row.comment), hit = record("block", row.ip, traffic, reason, row.seconds, { port: row.port, mask: row.mask });
      tellBlock(row.ip, traffic, reason, hit);
    }
  }
  function tellBlock(ip, traffic, reason, hit) {
      const from = place(hit.where), what = `${traffic}: ${reason}`, row = { ip };
      if (hit.who.yes) return alert("serious", `known:${ip}`, KNOWN_AGAIN_MS, `Blocked address in use: ${ip}`, `${what}. Used by ${hit.who.text}. ${from}.`);
      if (hit.count === PERSISTENT) return alert("serious", `persistent:${ip}`, DAY, `Keeps attacking: ${ip}`, `Blocked ${PERSISTENT} times within the hour. ${what}. ${from}.`);
      if (!hit.isNew) return;
      fresh = [...fresh.filter((item) => now() - item.at < HOUR), { at: now(), ip: row.ip, country: hit.where.countryName }];
      if (fresh.length > NEW_PER_HOUR) {
        const counts = Object.entries(fresh.reduce((sum, item) => ({ ...sum, [item.country]: (sum[item.country] || 0) + 1 }), {})).sort((a, b) => b[1] - a[1]).map(([name, count]) => `${name} ${count}`);
        alert("serious", "many", HOUR, `${fresh.length} addresses blocked in an hour`, `Mostly from ${list(counts)}. Ask your AI app for a security report.`);
      } else {
        const say = (threat) => alert("new", `block:${ip}`, DAY, `PBX blocked ${ip}`, [threat?.country ? place({ ...locate(ip), threat }) : from, threatText(threat && { ...threat, why: threat.why.slice(0, 4), owner: "" }), what].filter(Boolean).join(". ") + ".");
        // The alert waits a few seconds, so that it can say who this is.
        if (threats?.on()) threats.check(ip).then(say, () => say(null)); else say(null);
      }
  }
  // The PBX's own record, read once a minute. Each of its rows is one block. A row that belongs to a block seen live is
  // paired with it, one to one, so nothing counts twice and quick blocks after each other all count. Only a fresh one is an alert.
  const around = db.prepare("SELECT * FROM security_events WHERE kind='block' AND ip=? AND first<=? AND last>=? ORDER BY last DESC LIMIT 1");
  const widen = db.prepare("UPDATE security_events SET first=MIN(first,?), last=MAX(last,?), count=count+1, longest=MAX(longest,?) WHERE id=?");
  const PAIR_MS = 30_000;
  const take = (items, ip, at) => { const index = items.findIndex((item) => item.ip === ip && Math.abs(item.at - at) <= PAIR_MS); if (index < 0) return false; items.splice(index, 1); return true; };
  const seenLive = (ip) => { hits = [...hits.filter((item) => now() - item.at < 10 * 60_000), { ip, at: now() }].slice(-2000); put.run("hits", JSON.stringify(hits)); };
  function sawHistory(data) {
    const rows = readHistory(data).filter((row) => row.at <= now() + HOUR && now() - row.at < KEEP_DAYS * DAY && (lastHistory === null || row.at > lastHistory)); let added = 0, old = null;
    if (lastHistory === null) { // the first time: build it from the record, next to what was seen live before
      db.prepare(`DELETE FROM security_events WHERE kind='block' AND detail LIKE '%"attempts"%'`).run();
      // Written by the first test build, which took the PBX's running total for tries just before the sign-in.
      db.prepare("DELETE FROM security_events WHERE kind='login' AND reason LIKE 'signed in after%' AND detail NOT LIKE '%\"total\"%'").run();
      old = db.prepare("SELECT ip, first, last FROM security_events WHERE kind='block'").all();
    }
    for (const row of rows) {
      if (take(hits, row.ip, row.at) || old?.some((item) => item.ip === row.ip && row.at >= item.first - PAIR_MS && row.at <= item.last + PAIR_MS)) continue;
      const where = locate(row.ip), who = known(row.ip), same = around.get(row.ip, row.at + SAME_ATTACK_MS, row.at - SAME_ATTACK_MS);
      if (same) widen.run(row.at, row.at, row.seconds, same.id);
      else insert.run("block", row.ip, row.traffic, row.reason, row.at, row.at, 1, row.seconds, where.country, where.network, who.text, JSON.stringify({ port: row.port, attempts: row.attempts }));
      added += 1; if (now() - row.at < PAIR_MS) early.push({ ip: row.ip, at: row.at });
      if (now() - row.at < 10 * 60_000) tellBlock(row.ip, row.traffic, row.reason, { count: same ? same.count + 1 : 1, isNew: !same, where, who });
    }
    if (rows.length || lastHistory === null) { lastHistory = Math.max(lastHistory || 0, ...rows.map((row) => row.at)); put.run("lastHistory", JSON.stringify(lastHistory)); put.run("hits", JSON.stringify(hits)); }
    status = { ...status, history: true };
    return added;
  }
  // One address on request: a stranger is looked up now. Someone this PBX knows is not sent anywhere.
  async function investigate(value) { const ip = addressOf(value); if (ip && threats?.on() && !isPrivate(ip) && !known(ip).yes) await threats.check(ip); return address(value); }
  // What the threat check may be asked about: strangers the PBX blocked in the last week, or that flood it. Nobody this PBX knows.
  // The strangers that connect most. They can stay just under the PBX's limits, so nobody would hear of them.
  const regulars = () => connections.addresses.filter((row) => row.connections >= REGULAR && !isPrivate(row.ip) && !known(row.ip).yes && !access.manual.some((rule) => !rule.allow && inRange(row.ip, rule.ip, rule.mask))).slice(0, 25);
  // A known attacker among them is told once a week for its network, not once for each of its addresses. Not one that the
  // PBX blocked in the last day: that was told already.
  function tellRegulars() {
    const told24 = new Set(db.prepare("SELECT DISTINCT ip FROM security_events WHERE kind='block' AND last>=?").all(now() - DAY).map((row) => row.ip)), nets = new Map();
    for (const row of regulars()) { const threat = threats?.known(row.ip); if (threat?.level !== "high" || told24.has(row.ip)) continue; const net = row.ip.includes(":") ? row.ip : row.ip.replace(/\.\d+$/, ".0/24"); nets.set(net, [...(nets.get(net) || []), { ...row, threat }]); }
    for (const [net, rows] of nets) {
      const one = rows.length === 1, total = rows.reduce((sum, row) => sum + row.connections, 0);
      alert("new", `regular:${net}`, 7 * DAY, one ? `Known attacker keeps connecting: ${rows[0].ip}` : `Known attackers keep connecting: ${rows.length} addresses in ${net}`,
        `${plural(total, "connection")} in the last day, and the PBX did not block ${one ? "it" : "them"}. Nobody here uses ${one ? "it" : "them"}. You can block ${one ? "it" : "them"} on the Security page. ${place({ ...locate(rows[0].ip), threat: rows[0].threat })}. ${threatText({ ...rows[0].threat, why: rows[0].threat.why.slice(0, 3), owner: "" })}.`);
    }
  }
  const suspects = () => {
    const flood = connections.addresses.filter((row) => row.busiest >= 50 || row.connections >= 500).map((row) => row.ip);
    return [...new Set([...db.prepare("SELECT DISTINCT ip FROM security_events WHERE kind='block' AND last>=? ORDER BY last DESC LIMIT 500").all(now() - 7 * DAY).map((row) => row.ip), ...flood, ...regulars().map((row) => row.ip)])].filter((ip) => !isPrivate(ip) && !known(ip).yes);
  };
  const sawConnections = (data) => { connections = readConnections(data); };

  function sawLogins(data) {
    logins = rowsOf(data).filter((row) => row && row.address && row.stamp).map((row) => ({ ip: addressOf(row.address), account: clean(row.account, 60) || "unknown", domain: clean(row.domain, 120), at: Number(row.stamp) * 1000, total: Number(row.failures) || 0, ok: row.success === undefined || yes(row.success), ua: clean(row.ua, 160) })).filter((row) => row.ip);
    // The PBX's number is a running total for that browser, so only what was added since its last sign-in counts.
    const keyOf = (row) => [row.account, row.domain, row.ip, row.ua].join("|").slice(0, 300), next = { ...tries };
    for (const row of [...logins].sort((a, b) => a.at - b.at)) {
      const key = keyOf(row), was = next[key];
      row.failures = was && was.total <= row.total && was.at < row.at ? row.total - was.total : row.total;
      if (!was || row.at > was.at) next[key] = { at: row.at, total: row.total };
    }
    tries = Object.fromEntries(Object.entries(next).sort((a, b) => b[1].at - a[1].at).slice(0, 500)); put.run("tries", JSON.stringify(tries));
    const newest = logins.reduce((max, row) => Math.max(max, row.at), 0);
    // The first look only notes where to start: old sign-ins are in the report, not in an alert.
    if (lastLogin !== null) for (const row of logins.filter((item) => item.at > lastLogin)) {
      const where = locate(row.ip), home = homeOf(row.domain), away = Boolean(where.country && home.length && !home.includes(where.country));
      if (!(row.failures >= settings.failures) && !away) continue;
      const own = !away && ownPlace(row.ip); // someone at the office: worth a line in the report, not an alarm
      const reason = away ? `signed in from ${where.countryName}` : `signed in after ${plural(row.failures, "failed try", "failed tries")}`;
      record("login", row.ip, "Web", reason, 0, { account: row.account, domain: row.domain, failures: row.failures, total: row.total, ok: row.ok, own });
      if (own) continue;
      alert("serious", `login:${row.account}@${row.domain}:${row.ip}:${row.at}`, DAY, away ? `Sign-in from ${where.countryName}` : `${row.failures} failed tries, then signed in`, `${row.account}${row.domain ? `@${row.domain}` : " (PBX administrator)"} from ${row.ip}. ${place(where)}${away && row.failures ? `. ${plural(row.failures, "failed try", "failed tries")} before it` : ""}.`, row.domain);
    }
    if (newest && newest !== lastLogin) { lastLogin = Math.max(newest, lastLogin || 0); put.run("lastLogin", JSON.stringify(lastLogin)); }
    else if (lastLogin === null) { lastLogin = now(); put.run("lastLogin", JSON.stringify(lastLogin)); }
  }

  // An address a person allowed by hand, or where phones of this PBX are signed in.
  const ownPlace = (ip) => { const who = known(ip); return who.phones.length > 0 || who.rules.some((rule) => rule.allow); };

  // The countries a tenant's people are expected in. Set by hand, or worked out from the tenant's dialing code.
  // A sign-in without a tenant is a PBX administrator, who belongs to all of them.
  function homeOf(domain) {
    if (settings.countries.length) return settings.countries;
    if (domain && tenants.has(domain)) return countriesOfCode(tenants.get(domain));
    return domain ? [] : [...new Set([...tenants.values()].flatMap(countriesOfCode))];
  }
  function sawTenants(data) { tenants = new Map(rowsOf(data).filter((row) => row?.name).map((row) => [String(row.name), row.country])); for (const domain of [...devices.keys()]) if (!tenants.has(domain)) devices.delete(domain); }
  const away = (device) => { const where = locate(device.ip), home = homeOf(device.domain); return where.country && home.length && !home.includes(where.country) ? where : null; };
  function sawDevices(domain, data) {
    const rows = readDevices(domain, data); devices.set(domain, rows);
    for (const device of rows) if (!(now() - placed.get(device.ip) < HOUR)) { placed.set(device.ip, now()); place30.run(device.ip, deviceText(device), now()); }
    for (const device of rows) {
      const where = away(device); if (!where) continue;
      const how = device.provisioned ? "It was provisioned by this PBX" : "It was NOT provisioned by this PBX", key = `device:${domain}:${device.user}:${where.country}`;
      if (told[key] && now() - told[key] < DEVICE_AGAIN_MS) continue;
      const said = alert("serious", key, DEVICE_AGAIN_MS, `Extension ${device.user} is in ${where.countryName}`, `${device.ua || "Unknown device"} from ${device.ip} over ${device.transport || "SIP"}. ${how}. ${where.network || ""}`.trim(), domain);
      if (!said) { told[key] = now(); put.run("told", JSON.stringify(told)); }
      record("device", device.ip, `SIP over ${device.transport || "?"}`, `extension ${device.user} signed in from ${where.countryName}`, 0, { domain, user: device.user, ua: device.ua, provisioned: device.provisioned, kind: device.kind });
    }
  }

  const readRow = (row) => { let detail = {}; try { detail = JSON.parse(row.detail); } catch {} return { ...row, countryName: locate(row.ip).countryName || row.country, detail, first: new Date(row.first).toISOString(), last: new Date(row.last).toISOString() }; };
  function report({ hours = 24, ip } = {}) {
    const since = now() - hours * HOUR, only = ip ? addressOf(ip) : "";
    if (ip && !only) throw new SecurityProblem("That is not an IP address.");
    const rows = (only ? db.prepare("SELECT * FROM security_events WHERE ip=? AND last>=? ORDER BY last DESC LIMIT 2000").all(only, since) : db.prepare("SELECT * FROM security_events WHERE last>=? ORDER BY last DESC LIMIT 5000").all(since)).map(readRow);
    const blocks = rows.filter((row) => row.kind === "block"), sum = (items, key) => Object.entries(items.reduce((all, row) => ({ ...all, [key(row)]: (all[key(row)] || 0) + row.count }), {})).sort((a, b) => b[1] - a[1]).map(([name, count]) => ({ name, count }));
    const byIp = new Map();
    for (const row of blocks) {
      const item = byIp.get(row.ip) || { ip: row.ip, country: row.country, countryName: row.countryName, network: row.network, times: 0, first: row.first, last: row.last, traffic: new Set(), reasons: new Set(), longestSeconds: 0 };
      item.times += row.count; item.traffic.add(row.type); item.reasons.add(row.reason); item.longestSeconds = Math.max(item.longestSeconds, row.longest); if (row.first < item.first) item.first = row.first; if (row.last > item.last) item.last = row.last;
      byIp.set(row.ip, item);
    }
    const addresses = [...byIp.values()].map((item) => ({ ...item, traffic: [...item.traffic], reasons: [...item.reasons], knownAs: known(item.ip).text || null, threat: threats?.known(item.ip) || null })).sort((a, b) => b.times - a.times);
    const blockedNow = access.blocked.filter((row) => !only || inRange(only, row.ip, row.mask)).map((row) => ({ ip: row.ip, port: row.port || null, traffic: trafficOf(row.type), reason: reasonOf(row.comment), secondsLeft: row.seconds, ...pick(locate(row.ip)), knownAs: known(row.ip).text || null }));
    const all = [...devices.values()].flat().filter((device) => !only || device.ip === only), abroad = all.filter(away).map((device) => ({ ...device, ...pick(locate(device.ip)) }));
    const signIns = rows.filter((row) => row.kind === "login").map((row) => ({ at: row.last, ip: row.ip, countryName: row.countryName, network: row.network, account: row.detail.account, domain: row.detail.domain || null, failedBefore: row.detail.failures, why: row.reason, own: ownPlace(row.ip) && !/^signed in from/.test(row.reason) }));
    const toCheck = signIns.filter((row) => !row.own), covered = status.history ? started - DAY : started, busy = connections.addresses.filter((row) => !only || row.ip === only).slice(0, only ? 1 : 15).map((row) => ({ ...row, ...pick(locate(row.ip)), knownAs: known(row.ip).text || null, threat: threats?.known(row.ip) || null }));
    const times = blocks.reduce((total, row) => total + row.count, 0), range = hours === 24 ? "the last 24 hours" : hours % 24 ? `the last ${plural(hours, "hour")}` : `the last ${plural(hours / 24, "day")}`;
    const customers = addresses.filter((item) => item.knownAs);
    const summary = `${times ? `In ${range} the PBX blocked ${plural(addresses.length, "address", "addresses")}, ${plural(times, "time")} in all.` : `The PBX blocked nobody in ${range}.`}${customers.length ? ` ${plural(customers.length, "of them is", "of them are")} in use by a phone, trunk or person on this PBX.` : ""}${abroad.length ? ` ${plural(abroad.length, "signed-in device is", "signed-in devices are")} outside the expected countries.` : ""}${toCheck.length ? ` ${plural(toCheck.length, "web sign-in needs", "web sign-ins need")} a look.` : ""}${since < covered - HOUR ? ` The record starts on ${new Date(covered).toISOString().slice(0, 10)}.` : ""}`;
    return { hours, summary, totals: { addresses: addresses.length, blocks: times, blockedNow: blockedNow.length, customersBlocked: customers.length, devices: all.length, devicesAbroad: abroad.length, signIns: toCheck.length }, blockedNow, addresses: addresses.slice(0, 200), byCountry: sum(blocks, (row) => row.countryName || "Unknown country"), byTraffic: sum(blocks, (row) => `${row.type}: ${row.reason}`), devicesAbroad: abroad, signIns, setByHand: access.manual.filter((row) => !only || inRange(only, row.ip, row.mask)).map((row) => ({ ip: row.ip, mask: row.mask, allow: row.allow, comment: row.comment, ...pick(locate(row.ip)) })),
      connections: { from: connections.from, to: connections.to, total: connections.addresses.length, addresses: busy }, settings: { ...settings, expected: homeOf("") }, location: geoStatus(), threatCheck: threats ? { on: threats.status().on, problem: threats.status().problem } : null, watch: { ...status, since: new Date(started).toISOString() } };
  }
  const pick = ({ country, countryName, network }) => ({ country, countryName, network });
  function address(ip, { hours = 24 * KEEP_DAYS } = {}) {
    const at = addressOf(ip); if (!at) throw new SecurityProblem("That is not an IP address.");
    const who = known(at), found = report({ hours, ip: at });
    return { ...locate(at), private: isPrivate(at), threat: threats?.known(at) || null, knownAs: who.text || null, devices: who.phones.map(({ domain, user, ua, transport, kind, provisioned }) => ({ domain, user, ua, transport, kind, provisioned })), trunks: who.trunks, webSignIns: who.people, blockedNow: found.blockedNow, blocks: found.addresses[0] || null, connections: found.connections.addresses[0] || null, signIns: found.signIns, setByHand: found.setByHand, location: geoStatus() };
  }
  function save(input, by) { const next = checkSettings(input); audit("security_settings_saved", { actor: by, before: settings, after: next }); settings = next; put.run("settings", JSON.stringify(settings)); return view(); }
  const view = () => ({ ...settings, expected: homeOf("") });
  const tidy = () => { db.prepare("DELETE FROM security_events WHERE last<?").run(now() - KEEP_DAYS * DAY); db.prepare("DELETE FROM security_places WHERE last<?").run(now() - 30 * DAY); db.prepare("DELETE FROM security_events WHERE id<=(SELECT MAX(id) FROM security_events)-?").run(KEEP_ROWS); };

  const setSelf = (ips) => { self = [...new Set(ips.map(addressOf).filter((ip) => ip && !isPrivate(ip)))]; };
  const api = { usedBy, tellRegulars, suspects, investigate, setSelf, sawAccess, sawHistory, sawConnections, sawLogins, sawTenants, sawDevices, report, address, save, view, tidy, note: (change) => { status = { ...status, ...change }; } };
  current = api;
  return api;
}

// Every page of one of the PBX's records, newest first. Stops at a page that brings nothing new, so a PBX that ignores
// the page number is asked twice, not for ever.
export async function readPages(readPbx, type, { size = 100, pages = 50 } = {}) {
  const seen = new Map();
  for (let page = 1; page <= pages; page += 1) {
    const data = await readPbx("get_rest_system_access", { queryParams: { type, page, size } }), rows = Array.isArray(data?.content) ? data.content : null;
    if (!rows) throw new Error(`The PBX gave no ${type} record.`);
    const before = seen.size; for (const row of rows) seen.set(row?.id ?? JSON.stringify(row), row);
    if (seen.size === before || seen.size >= Number(data.total)) break;
  }
  return [...seen.values()];
}

// Reads the PBX on its own clock: the access list every 5 seconds, the login history, the block history and the tenants
// once a minute, the connection record every 15 minutes.
export function startSecurityWatch({ watch, threats = null, readPbx, audit = () => {}, everyMs = Number(process.env.VODIA_SECURITY_EVERY_MS) || 5000 }) {
  if (process.env.VODIA_WATCH === "off") return { stop() {} };
  let stopped = false, timer = null, looks = 0, failing = ""; const quiet = new Set();
  const slow = Math.max(1, Math.round(60_000 / everyMs));
  async function look() {
    try {
      if (looks % slow === 0) {
        watch.sawTenants(await readPbx("get_rest_system_domains", {})); watch.sawAccess(await readPbx("get_rest_system_access", {}));
        try { watch.sawLogins(await readPbx("get_rest_system_weblogin", { queryParams: { page: 1, size: 50 } })); } catch (error) { audit("security_logins_not_read", { reason: String(error?.message || error).slice(0, 160) }); }
        // Older PBX versions may not have these two records. The watch goes on without them.
        const extra = async (name, work) => { try { await work(); quiet.delete(name); } catch (error) { if (!quiet.has(name)) audit("security_record_not_read", { record: name, reason: String(error?.message || error).slice(0, 160) }); quiet.add(name); } };
        await extra("blocklist", async () => watch.sawHistory(await readPages(readPbx, "blocklist")));
        if (looks % (slow * 15) === 0) await extra("connections", async () => watch.sawConnections(await readPages(readPbx, "connections")));
        if (threats?.on()) threats.catchUp(watch.suspects()).then(() => watch.tellRegulars()).catch(() => {}); // in the background: it must not hold up the next look
        if (looks % (slow * 60) === 0) watch.tidy();
      } else watch.sawAccess(await readPbx("get_rest_system_access", {}));
      failing = ""; watch.note({ watching: true, lastCheck: new Date().toISOString(), lastError: null });
    } catch (error) {
      const why = String(error?.message || error).slice(0, 200);
      if (why !== failing) audit("security_watch_failed", { reason: why }); // once, not every 5 seconds
      failing = why; watch.note({ watching: true, lastError: why });
    }
    looks += 1;
  }
  const next = (ms) => { if (stopped) return; timer = setTimeout(async () => { await look(); next(everyMs); }, ms); timer.unref?.(); };
  // The trouble watch reads the registrations first (after 15 seconds), so a blocked customer is known as one.
  next(everyMs < 5000 ? everyMs : 25_000);
  return { stop() { stopped = true; clearTimeout(timer); } };
}

// For the AI tools: read only.
export const securityReport = (options) => { if (!current) throw new Error("The security watch is not running on this server."); return current.report(options); };
export const securityAddress = async (ip) => { if (!current) throw new Error("The security watch is not running on this server."); return current.investigate(ip); };
export const securityUse = (ip) => current?.usedBy(ip) || "";
export const securityNews = () => news.filter((item) => item.level === "serious" && Date.now() - item.at < HOUR);
export function resetSecurityWatch() { current = null; news = []; }
