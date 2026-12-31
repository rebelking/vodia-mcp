// The security watch: who is knocking on the PBX, who it blocked, and which signed-in devices are somewhere unexpected.
//
// What it reads, all without changing anything:
//   the access list    the addresses the PBX blocks or allows right now. A short block lasts 10 seconds, so it looks every 5.
//   the login history  web sign-ins that worked, with how many failed before them
//   the registrations  every signed-in phone, app and browser (handed over by the trouble watch, which reads them anyway)
// Each address gets its country and network (geo-v1.js) and what the PBX knows about it: a customer's phone, a trunk,
// an administrator, or nobody. A blocked customer is a different problem from a blocked attacker.
//
// Comments, device names and account names in these lists can be written by strangers. They are cut and cleaned, and only ever shown.
import { addressOf, inRange, isPrivate, locate, geoStatus } from "./geo-v1.js";

const HOUR = 3_600_000, DAY = 24 * HOUR, KEEP_DAYS = 90, KEEP_ROWS = 50_000;
const SAME_ATTACK_MS = HOUR; // the same address, blocked again for the same reason within an hour, is one row that counts up
const NEW_PER_HOUR = 5; // more new addresses than this in an hour become one alert
const PERSISTENT = 10; // blocked this often within one row: it keeps coming back
const DEVICE_AGAIN_MS = 7 * DAY, KNOWN_AGAIN_MS = 6 * HOUR;

export class SecurityProblem extends Error {}
const clean = (value, max = 120) => String(value ?? "").replace(/[\u0000-\u001f\u007f<>`]+/g, " ").replace(/\s+/g, " ").trim().slice(0, max);
const plural = (count, one, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;
const list = (items, max = 3) => items.length > max ? `${items.slice(0, max).join(", ")} and ${items.length - max} more` : items.join(", ");
const place = (row) => [row.countryName, row.network].filter(Boolean).join(", ");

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
export function createSecurityWatch({ db, audit = () => {}, onAlert = () => {}, now = () => Date.now() }) {
  db.exec(`CREATE TABLE IF NOT EXISTS security_events (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, ip TEXT NOT NULL, type TEXT NOT NULL, reason TEXT NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL,
      count INTEGER NOT NULL, longest INTEGER NOT NULL, country TEXT NOT NULL, network TEXT NOT NULL, known TEXT NOT NULL, detail TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS security_events_last ON security_events (last); CREATE INDEX IF NOT EXISTS security_events_ip ON security_events (ip, last);
    CREATE TABLE IF NOT EXISTS security_state (name TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID`);
  const get = db.prepare("SELECT value FROM security_state WHERE name=?"), put = db.prepare("INSERT INTO security_state (name,value) VALUES (?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value");
  const load = (name, other) => { try { return JSON.parse(get.get(name)?.value ?? "null") ?? other; } catch { return other; } };
  const recent = db.prepare("SELECT * FROM security_events WHERE kind=? AND ip=? AND type=? AND reason=? AND last>=? ORDER BY last DESC LIMIT 1");
  const insert = db.prepare("INSERT INTO security_events (kind,ip,type,reason,first,last,count,longest,country,network,known,detail) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)");
  const again = db.prepare("UPDATE security_events SET last=?, count=count+1, longest=MAX(longest,?), known=? WHERE id=?");
  let settings = { ...DEFAULTS, ...load("settings", {}) }, told = load("told", {}), lastLogin = load("lastLogin", null);
  let access = { blocked: [], manual: [], trunks: [] }, active = new Map(), devices = new Map(), logins = [], tenants = new Map(), fresh = [];
  let status = { watching: false, lastCheck: null, lastError: null };

  // Everything this PBX knows about an address.
  function known(ip) {
    const phones = [...devices.values()].flat().filter((device) => device.ip === ip), trunks = access.trunks.filter((row) => inRange(ip, row.ip, row.mask));
    const people = [...new Set(logins.filter((row) => row.ip === ip).map((row) => row.account))], rules = access.manual.filter((row) => inRange(ip, row.ip, row.mask));
    const parts = [phones.length && list([...new Set(phones.map(deviceText))]), trunks.length && `trunk ${list([...new Set(trunks.map((row) => row.name))])}`, people.length && `web sign-in ${list(people)}`, rules.some((row) => row.allow) && "allowed by hand on the access list"].filter(Boolean);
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
      const traffic = trafficOf(row.type), reason = reasonOf(row.comment), hit = record("block", row.ip, traffic, reason, row.seconds, { port: row.port, mask: row.mask });
      const from = place(hit.where), what = `${traffic}: ${reason}`;
      if (hit.who.yes) { alert("serious", `known:${row.ip}`, KNOWN_AGAIN_MS, `Blocked address in use: ${row.ip}`, `${what}. Used by ${hit.who.text}. ${from}.`); continue; }
      if (hit.count === PERSISTENT) { alert("serious", `persistent:${row.ip}`, DAY, `Keeps attacking: ${row.ip}`, `Blocked ${PERSISTENT} times within the hour. ${what}. ${from}.`); continue; }
      if (!hit.isNew) continue;
      fresh = [...fresh.filter((item) => now() - item.at < HOUR), { at: now(), ip: row.ip, country: hit.where.countryName }];
      if (fresh.length > NEW_PER_HOUR) {
        const counts = Object.entries(fresh.reduce((sum, item) => ({ ...sum, [item.country]: (sum[item.country] || 0) + 1 }), {})).sort((a, b) => b[1] - a[1]).map(([name, count]) => `${name} ${count}`);
        alert("serious", "many", HOUR, `${fresh.length} addresses blocked in an hour`, `Mostly from ${list(counts)}. Ask your AI app for a security report.`);
      } else alert("new", `block:${row.ip}`, DAY, `PBX blocked ${row.ip}`, `${from}. ${what}.`);
    }
  }

  function sawLogins(data) {
    logins = rowsOf(data).filter((row) => row && row.address && row.stamp).map((row) => ({ ip: addressOf(row.address), account: clean(row.account, 60) || "unknown", domain: clean(row.domain, 120), at: Number(row.stamp) * 1000, failures: Number(row.failures) || 0, ok: yes(row.success), ua: clean(row.ua, 160) })).filter((row) => row.ip);
    const newest = logins.reduce((max, row) => Math.max(max, row.at), 0);
    // The first look only notes where to start: old sign-ins are in the report, not in an alert.
    if (lastLogin !== null) for (const row of logins.filter((item) => item.at > lastLogin)) {
      const where = locate(row.ip), home = homeOf(row.domain), away = Boolean(where.country && home.length && !home.includes(where.country));
      if (!(row.failures >= settings.failures) && !away) continue;
      const reason = away ? `signed in from ${where.countryName}` : `signed in after ${plural(row.failures, "failed try", "failed tries")}`;
      record("login", row.ip, "Web", reason, 0, { account: row.account, domain: row.domain, failures: row.failures, ok: row.ok });
      alert("serious", `login:${row.account}@${row.domain}:${row.ip}:${row.at}`, DAY, away ? `Sign-in from ${where.countryName}` : `${row.failures} failed tries, then signed in`, `${row.account}${row.domain ? `@${row.domain}` : " (PBX administrator)"} from ${row.ip}. ${place(where)}${away && row.failures ? `. ${plural(row.failures, "failed try", "failed tries")} before it` : ""}.`, row.domain);
    }
    if (newest && newest !== lastLogin) { lastLogin = Math.max(newest, lastLogin || 0); put.run("lastLogin", JSON.stringify(lastLogin)); }
    else if (lastLogin === null) { lastLogin = now(); put.run("lastLogin", JSON.stringify(lastLogin)); }
  }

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
    const addresses = [...byIp.values()].map((item) => ({ ...item, traffic: [...item.traffic], reasons: [...item.reasons], knownAs: known(item.ip).text || null })).sort((a, b) => b.times - a.times);
    const blockedNow = access.blocked.filter((row) => !only || inRange(only, row.ip, row.mask)).map((row) => ({ ip: row.ip, port: row.port || null, traffic: trafficOf(row.type), reason: reasonOf(row.comment), secondsLeft: row.seconds, ...pick(locate(row.ip)), knownAs: known(row.ip).text || null }));
    const all = [...devices.values()].flat().filter((device) => !only || device.ip === only), abroad = all.filter(away).map((device) => ({ ...device, ...pick(locate(device.ip)) }));
    const signIns = rows.filter((row) => row.kind === "login").map((row) => ({ at: row.last, ip: row.ip, countryName: row.countryName, network: row.network, account: row.detail.account, domain: row.detail.domain || null, failedBefore: row.detail.failures, why: row.reason }));
    const times = blocks.reduce((total, row) => total + row.count, 0), range = hours === 24 ? "the last 24 hours" : hours % 24 ? `the last ${plural(hours, "hour")}` : `the last ${plural(hours / 24, "day")}`;
    const customers = addresses.filter((item) => item.knownAs);
    const summary = `${times ? `In ${range} the PBX blocked ${plural(addresses.length, "address", "addresses")}, ${plural(times, "time")} in all.` : `The PBX blocked nobody in ${range}.`}${customers.length ? ` ${plural(customers.length, "of them is", "of them are")} in use by a phone, trunk or person on this PBX.` : ""}${abroad.length ? ` ${plural(abroad.length, "signed-in device is", "signed-in devices are")} outside the expected countries.` : ""}${signIns.length ? ` ${plural(signIns.length, "web sign-in needs", "web sign-ins need")} a look.` : ""}`;
    return { hours, summary, totals: { addresses: addresses.length, blocks: times, blockedNow: blockedNow.length, customersBlocked: customers.length, devices: all.length, devicesAbroad: abroad.length, signIns: signIns.length }, blockedNow, addresses: addresses.slice(0, 200), byCountry: sum(blocks, (row) => row.countryName || "Unknown country"), byTraffic: sum(blocks, (row) => `${row.type}: ${row.reason}`), devicesAbroad: abroad, signIns, setByHand: access.manual.filter((row) => !only || inRange(only, row.ip, row.mask)).map((row) => ({ ip: row.ip, mask: row.mask, allow: row.allow, comment: row.comment, ...pick(locate(row.ip)) })),
      settings: { ...settings, expected: homeOf("") }, location: geoStatus(), watch: { ...status } };
  }
  const pick = ({ country, countryName, network }) => ({ country, countryName, network });
  function address(ip, { hours = 24 * KEEP_DAYS } = {}) {
    const at = addressOf(ip); if (!at) throw new SecurityProblem("That is not an IP address.");
    const who = known(at), found = report({ hours, ip: at });
    return { ...locate(at), private: isPrivate(at), knownAs: who.text || null, devices: who.phones.map(({ domain, user, ua, transport, kind, provisioned }) => ({ domain, user, ua, transport, kind, provisioned })), trunks: who.trunks, webSignIns: who.people, blockedNow: found.blockedNow, blocks: found.addresses[0] || null, signIns: found.signIns, setByHand: found.setByHand, location: geoStatus() };
  }
  function save(input, by) { const next = checkSettings(input); audit("security_settings_saved", { actor: by, before: settings, after: next }); settings = next; put.run("settings", JSON.stringify(settings)); return view(); }
  const view = () => ({ ...settings, expected: homeOf("") });
  const tidy = () => { db.prepare("DELETE FROM security_events WHERE last<?").run(now() - KEEP_DAYS * DAY); db.prepare("DELETE FROM security_events WHERE id<=(SELECT MAX(id) FROM security_events)-?").run(KEEP_ROWS); };

  const api = { sawAccess, sawLogins, sawTenants, sawDevices, report, address, save, view, tidy, note: (change) => { status = { ...status, ...change }; } };
  current = api;
  return api;
}

// Reads the PBX on its own clock: the access list every 5 seconds, the login history and the tenants once a minute.
export function startSecurityWatch({ watch, readPbx, audit = () => {}, everyMs = Number(process.env.VODIA_SECURITY_EVERY_MS) || 5000 }) {
  if (process.env.VODIA_WATCH === "off") return { stop() {} };
  let stopped = false, timer = null, looks = 0, failing = "";
  const slow = Math.max(1, Math.round(60_000 / everyMs));
  async function look() {
    try {
      if (looks % slow === 0) {
        watch.sawTenants(await readPbx("get_rest_system_domains", {})); watch.sawAccess(await readPbx("get_rest_system_access", {}));
        try { watch.sawLogins(await readPbx("get_rest_system_weblogin", { queryParams: { page: 1, size: 50 } })); } catch (error) { audit("security_logins_not_read", { reason: String(error?.message || error).slice(0, 160) }); }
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
export const securityAddress = (ip) => { if (!current) throw new Error("The security watch is not running on this server."); return current.address(ip); };
export const securityNews = () => news.filter((item) => item.level === "serious" && Date.now() - item.at < HOUR);
export function resetSecurityWatch() { current = null; news = []; }
