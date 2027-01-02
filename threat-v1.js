// Who is this address really? For an address the PBX blocked, or that floods it, this server goes out and asks:
//   AbuseIPDB     how many people reported it, for what, and when last. Free, needs a free key.
//   Spamhaus DROP whole networks run by criminals. Free lists, downloaded once a day and looked up here.
//   the registry  who the address is registered to and where to complain (RDAP, the official successor of whois). Free.
//   reverse DNS   the name the address gives itself.
//   DB-IP         threat level, VPN and proxy. Optional, paid, needs the Extended plan.
// Only strangers are looked up, never a phone, trunk, person or this server. VODIA_LOOKUPS=off (or VODIA_GEO=off, for a
// server without internet) turns all of it off, except a service that a person gave a key for.
//
// Every answer is someone else's text. Only expected values and cleaned names get through, never a report's comment.
import { promises as dns } from "node:dns";
import { BlockList, isIP } from "node:net";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { addressOf, countryName, isPrivate, locate } from "./geo-v1.js";

const DAY = 86_400_000, HOUR = 3_600_000;
export const THREAT_PER_DAY = 500; // for each service with a key, so an attack from thousands of addresses can't use up the plan
export class ThreatProblem extends Error {}
const problem = (text, code) => Object.assign(new ThreatProblem(text), { code });
const clean = (value, max = 80) => String(value ?? "").replace(/[\u0000-\u001f\u007f<>`]+/g, " ").replace(/\s+/g, " ").trim().slice(0, max);
const LEVELS = ["low", "medium", "high"], higher = (a, b) => LEVELS.indexOf(a) >= LEVELS.indexOf(b) ? a : b;

// --- AbuseIPDB ---
const KINDS = { 3: "fraud orders", 4: "DDoS", 5: "FTP password guessing", 7: "phishing", 8: "VoIP fraud", 9: "open proxy", 10: "web spam", 11: "email spam", 13: "VPN", 14: "port scans", 15: "hacking", 16: "SQL injection", 17: "spoofing", 18: "password guessing", 19: "bad web bots", 20: "hacked host", 21: "web attacks", 22: "SSH attacks", 23: "attacks on devices" };
export function readAbuse(data) {
  const row = data?.data, score = Number(row?.abuseConfidenceScore); if (!row || !Number.isFinite(score) || score < 0 || score > 100) return null;
  const counts = {}; for (const report of Array.isArray(row.reports) ? row.reports.slice(0, 200) : []) for (const id of Array.isArray(report?.categories) ? report.categories : []) if (KINDS[id]) counts[KINDS[id]] = (counts[KINDS[id]] || 0) + 1;
  const last = Date.parse(row.lastReportedAt || "");
  return { score: Math.round(score), reports: Math.max(0, Math.floor(Number(row.totalReports) || 0)), reporters: Math.max(0, Math.floor(Number(row.numDistinctUsers) || 0)), last: Number.isFinite(last) ? new Date(last).toISOString() : null,
    kinds: Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 4).map(([name]) => name), country: /^[A-Z]{2}$/.test(row.countryCode || "") ? countryName(row.countryCode) : "", usage: clean(row.usageType, 60), tor: row.isTor === true, trusted: row.isWhitelisted === true };
}
// --- DB-IP ---
const FLAGS = { "anonymous-proxy": "anonymous proxy", "fake-crawler": "fake search engine", "port-scan": "scans ports", "attack-source": "known attack source", bot: "bot" };
export function readDbip(data) {
  const level = LEVELS.includes(data?.threatLevel) ? data.threatLevel : null; if (!level) return null;
  const type = ["http", "vpn", "tor"].includes(data.proxyType) ? data.proxyType : "", why = [];
  if (data.isProxy === true) why.push({ vpn: "VPN", tor: "Tor", http: "web proxy" }[type] || "proxy");
  if (data.isCrawler === true) why.push("search engine or crawler");
  for (const flag of Array.isArray(data.threatDetails) ? data.threatDetails.slice(0, 20) : []) {
    const [, name, about] = /^([a-z-]{2,30})(?::([a-z0-9 _.-]{1,30}))?$/i.exec(String(flag)) || []; if (!name) continue;
    const text = name === "attack-target" && about ? `attacks ${about}` : name === "bot-type" && about ? `${about} bot` : FLAGS[name];
    if (text && !(text === "anonymous proxy" && data.isProxy === true) && !why.includes(text)) why.push(text);
  }
  return { level, why: why.slice(0, 6) };
}
// --- The registry (RDAP) ---
export function readRegistry(data) {
  if (!data || typeof data !== "object" || !(data.handle || data.name || data.startAddress)) return null;
  const found = []; const walk = (items, depth) => { for (const item of Array.isArray(items) ? items.slice(0, 30) : []) { found.push(item); if (depth < 3) walk(item?.entities, depth + 1); } }; walk(data.entities, 0);
  const card = (item, name) => (Array.isArray(item?.vcardArray?.[1]) ? item.vcardArray[1] : []).find((line) => line?.[0] === name)?.[3], has = (item, role) => Array.isArray(item?.roles) && item.roles.includes(role);
  const mail = found.filter((item) => has(item, "abuse")).map((item) => String(card(item, "email") || "").trim()).find((text) => /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{3,190}$/.test(text));
  return { owner: clean(card(found.find((item) => has(item, "registrant") && card(item, "fn")), "fn") || "") || clean(data.name), abuse: mail || "", range: isIP(String(data.startAddress || "").split("/")[0]) && isIP(String(data.endAddress || "").split("/")[0]) ? `${data.startAddress.split("/")[0]} - ${data.endAddress.split("/")[0]}` : "" };
}
// --- Spamhaus DROP: one JSON object per line ---
const DROP = { v4: "drop_v4.json", v6: "drop_v6.json", asn: "asndrop.json" };
export function readDrop(texts) {
  const nets = new BlockList(), asns = new Set(); let count = 0;
  for (const text of [texts.v4, texts.v6, texts.asn]) for (const line of String(text || "").split("\n")) {
    let row; try { row = JSON.parse(line); } catch { continue; }
    const [ip, bits] = String(row?.cidr || "").split("/"), kind = isIP(ip);
    if (kind && /^\d{1,3}$/.test(bits || "") && Number(bits) >= 8 && Number(bits) <= (kind === 4 ? 32 : 128)) { nets.addSubnet(ip, Number(bits), `ipv${kind}`); count += 1; }
    else if (Number.isInteger(row?.asn) && row.asn > 0) { asns.add(row.asn); count += 1; }
  }
  return { count, network: (ip) => nets.check(ip, `ipv${isIP(ip)}`), operator: (asn) => asns.has(asn) };
}

// All of it together. No level means that nobody who judges addresses said anything, which is not the same as harmless.
function judge({ abuse, dbip, drop, registry, hostname }) {
  let level = null; const why = [];
  if (abuse) {
    level = abuse.trusted ? "low" : abuse.score >= 75 ? "high" : abuse.score >= 25 ? "medium" : "low";
    if (abuse.trusted) why.push("trusted service on AbuseIPDB");
    if (abuse.reports) why.push(`reported ${abuse.reports.toLocaleString("en-US")} times by ${abuse.reporters.toLocaleString("en-US")} ${abuse.reporters === 1 ? "person" : "people"}`, ...abuse.kinds);
    else if (!abuse.trusted) why.push("no reports on AbuseIPDB");
    if (abuse.tor) why.push("Tor");
  }
  if (dbip) { level = level ? higher(level, dbip.level) : dbip.level; why.push(...dbip.why.filter((text) => !why.includes(text))); }
  if (drop?.network) { level = "high"; why.push("criminal network on Spamhaus DROP"); }
  else if (drop?.operator) { level = higher(level || "medium", "medium"); why.push("network operator on Spamhaus DROP"); }
  return { level, why: why.slice(0, 10), score: abuse?.score ?? null, lastReported: abuse?.last || null, country: abuse?.country || "", usage: abuse?.usage || "", owner: registry?.owner || "", abuseContact: registry?.abuse || "", range: registry?.range || "", hostname: hostname || "",
    sources: [abuse && "AbuseIPDB", drop && "Spamhaus DROP", registry && "the IP registry", dbip && "DB-IP"].filter(Boolean) };
}
export const threatText = (threat) => !threat ? "" : [threat.level && `Threat level ${threat.level}${threat.why.length ? `: ${threat.why.join(", ")}` : ""}`, threat.owner && `Registered to ${threat.owner}`].filter(Boolean).join(". ");

export const SOURCES = {
  abuseipdb: { label: "AbuseIPDB", slot: "threat-key:abuseipdb", pattern: /^[A-Za-z0-9]{40,160}$/ },
  dbip: { label: "DB-IP", slot: "threat-key:db-ip", pattern: /^[A-Za-z0-9_-]{8,128}$/ },
};
const DBIP_SAYS = { INVALID_KEY: "DB-IP does not know this key.", EXPIRED: "This DB-IP key has expired.", RESTRICTED: "This DB-IP plan does not include the threat data. It is in the Extended plan.", OVER_QUERY_LIMIT: "The DB-IP plan's lookups for today are used up.", UNAVAILABLE: "DB-IP is not available right now." };
const REGISTRIES = /(?:^|\.)(?:arin\.net|ripe\.net|apnic\.net|lacnic\.net|afrinic\.net|registro\.br|nic\.ad\.jp|kisa\.or\.kr|twnic\.tw|cnnic\.cn|idnic\.net)$/;

export function createThreatCheck({ db, dir = null, audit = () => {}, get = fetch, reverse = (ip) => dns.reverse(ip), now = () => Date.now(), off = process.env.VODIA_LOOKUPS === "off" || process.env.VODIA_GEO === "off" }) {
  db.exec(`CREATE TABLE IF NOT EXISTS security_profiles (ip TEXT PRIMARY KEY, at INTEGER NOT NULL, until INTEGER NOT NULL, data TEXT NOT NULL) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS mcp_settings (name TEXT PRIMARY KEY, value TEXT NOT NULL, changed_at INTEGER NOT NULL, changed_by TEXT NOT NULL)`);
  const put = (name, value, by) => db.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES (?,?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,changed_at=excluded.changed_at,changed_by=excluded.changed_by").run(name, JSON.stringify(value), now(), by);
  const setting = (name) => { const row = db.prepare("SELECT value,changed_at,changed_by FROM mcp_settings WHERE name=?").get(name); if (!row) return null; try { return { value: JSON.parse(row.value), at: row.changed_at, by: row.changed_by }; } catch { return null; } };
  const keyOf = (source) => setting(SOURCES[source].slot)?.value?.key || null;
  const state = { abuseipdb: { problem: null, until: 0 }, dbip: { problem: null, until: 0 }, registry: { problem: null, until: 0 } }, asking = new Map();
  let used = setting("threat-count")?.value; if (!used?.day || !used.count || typeof used.count !== "object") used = { day: "", count: {} };
  const today = (source) => { const day = new Date(now()).toISOString().slice(0, 10); if (used.day !== day) used = { day, count: {} }; return used.count[source] || 0; };
  const spend = (source) => { used = { day: used.day, count: { ...used.count, [source]: today(source) + 1 } }; put("threat-count", used, "server"); };

  // DB-IP wants its key in the address. So no address, answer or error text of a service is ever logged or shown.
  async function ask(name, url, headers = {}, redirect = "error") {
    let reply; try { reply = await get(url, { signal: AbortSignal.timeout(6000), redirect, headers: { accept: "application/json", ...headers } }); } catch { throw problem(`${name} could not be reached from this server.`, "UNREACHABLE"); }
    if (redirect === "manual" && reply.status >= 300 && reply.status < 400) return { reply, data: null };
    let data = null; try { data = JSON.parse((await reply.text()).slice(0, 2_000_000)); } catch {}
    return { reply, data };
  }
  async function askAbuse(key, ip) {
    const { reply, data } = await ask("AbuseIPDB", `https://api.abuseipdb.com/api/v2/check?${new URLSearchParams({ ipAddress: ip, maxAgeInDays: "90", verbose: "true" })}`, { Key: key });
    if (reply.status === 401 || reply.status === 403) throw problem("AbuseIPDB does not know this key.", "KEY");
    if (reply.status === 429) throw problem("The free AbuseIPDB lookups for today are used up.", "LIMIT");
    const found = reply.ok ? readAbuse(data) : null; if (!found) throw problem("AbuseIPDB gave an answer that could not be read.", "UNREADABLE");
    return found;
  }
  async function askDbip(key, path) {
    const { reply, data } = await ask("DB-IP", `https://api.db-ip.com/v2/${encodeURIComponent(key)}${path}`);
    if (!data || typeof data !== "object") throw problem("DB-IP gave an answer that could not be read.", "UNREADABLE");
    if (data.errorCode || !reply.ok) { const code = Object.hasOwn(DBIP_SAYS, data.errorCode) ? data.errorCode : ""; throw problem(DBIP_SAYS[code] || "DB-IP refused the lookup.", code === "OVER_QUERY_LIMIT" ? "LIMIT" : ["INVALID_KEY", "EXPIRED", "RESTRICTED"].includes(code) ? "KEY" : "OTHER"); }
    return data;
  }
  // rdap.org only says which registry has the address. It is followed there, and nowhere else.
  async function askRegistry(ip) {
    let url = `https://rdap.org/ip/${ip}`;
    for (let step = 0; step < 4; step += 1) {
      const { reply, data } = await ask("The IP registry", url, { accept: "application/rdap+json" }, "manual");
      if (data || !(reply.status >= 300 && reply.status < 400)) { if (reply.status === 429) throw problem("The IP registry asked to slow down.", "LIMIT_SHORT"); return reply.ok ? readRegistry(data) : null; }
      let next; try { next = new URL(reply.headers.get("location") || "", url); } catch { return null; }
      if (next.protocol !== "https:" || !REGISTRIES.test(next.hostname)) return null;
      url = next.href;
    }
    return null;
  }

  let drop = null, dropAt = null;
  function loadDrop() { if (!dir) return; const texts = {}; for (const [kind, name] of Object.entries(DROP)) { const file = join(dir, name); if (existsSync(file)) { texts[kind] = readFileSync(file, "utf8"); dropAt = statSync(file).mtimeMs; } } const next = readDrop(texts); drop = next.count ? next : null; }
  // Spamhaus asks for one download a day at most. A list that looks wrong never replaces a good one.
  async function updateDrop() {
    if (!dir || off) return; mkdirSync(dir, { recursive: true, mode: 0o700 });
    for (const [kind, name] of Object.entries(DROP)) {
      const file = join(dir, name); if (existsSync(file) && now() - statSync(file).mtimeMs < DAY) continue;
      try {
        const reply = await get(`https://www.spamhaus.org/drop/${name}`, { signal: AbortSignal.timeout(60_000) }); if (!reply.ok) throw new Error(`HTTP ${reply.status}`);
        const text = await reply.text(); if (text.length > 20_000_000 || readDrop({ [kind]: text }).count < 5) throw new Error("the list could not be used");
        writeFileSync(`${file}.tmp`, text, { mode: 0o600 }); chmodSync(`${file}.tmp`, 0o600); renameSync(`${file}.tmp`, file);
      } catch (error) { audit("spamhaus_list_not_updated", { list: name, reason: clean(error?.message, 120) }); }
    }
    loadDrop();
  }
  function start() { loadDrop(); if (off || !dir) return { stop() {} }; const look = () => updateDrop().catch(() => {}); const first = setTimeout(look, 4000), timer = setInterval(look, 6 * HOUR); first.unref?.(); timer.unref?.(); return { stop() { clearTimeout(first); clearInterval(timer); } }; }

  const on = () => !off || Boolean(keyOf("abuseipdb") || keyOf("dbip"));
  const known = (value) => { const ip = addressOf(value), row = ip && db.prepare("SELECT at,until,data FROM security_profiles WHERE ip=?").get(ip); if (!row || now() >= row.until) return null; try { return { ...JSON.parse(row.data), checkedAt: new Date(row.at).toISOString() }; } catch { return null; } };

  // One address, everywhere at once. Never throws: a source that fails is left out, and the address is asked again in an hour.
  async function check(value) {
    const ip = addressOf(value); if (!ip || isPrivate(ip) || !on()) return null;
    const have = known(ip); if (have) return have;
    if (asking.has(ip)) return asking.get(ip);
    const work = (async () => {
      let whole = true;
      const tryIt = async (source, limited, job) => {
        const at = state[source]; if (now() < at.until || (limited && today(source) >= THREAT_PER_DAY)) { whole = false; return null; }
        if (limited) spend(source);
        try { const found = await job(); at.problem = null; return found; } catch (error) {
          whole = false; const why = error instanceof ThreatProblem ? error.message : "The lookup failed."; if (why !== at.problem) audit("threat_check_failed", { source, reason: why });
          at.problem = why; at.until = now() + (error.code === "LIMIT" ? DAY - now() % DAY : error.code === "KEY" ? 6 * HOUR : error.code === "UNREACHABLE" || error.code === "LIMIT_SHORT" ? 60_000 : 5 * 60_000); return null;
        }
      };
      const abuseKey = keyOf("abuseipdb"), dbipKey = keyOf("dbip");
      const [abuse, dbip, registry, hostname] = await Promise.all([
        abuseKey ? tryIt("abuseipdb", true, () => askAbuse(abuseKey, ip)) : null,
        dbipKey ? tryIt("dbip", true, async () => { const found = readDbip(await askDbip(dbipKey, `/${ip}`)); if (!found) throw problem(DBIP_SAYS.RESTRICTED, "KEY"); return found; }) : null,
        off ? null : tryIt("registry", false, () => askRegistry(ip)),
        off ? null : Promise.race([reverse(ip).then((names) => { const name = String(names?.[0] || ""); return /^[a-z0-9._-]{3,200}$/i.test(name) ? name : ""; }, () => ""), new Promise((done) => { setTimeout(done, 3000, "").unref?.(); })]),
      ]);
      const asn = Number((/\(AS(\d+)\)$/.exec(locate(ip).network) || [])[1]) || 0, listed = drop ? { network: drop.network(ip), operator: drop.operator(asn) } : null;
      const found = judge({ abuse, dbip, registry, hostname, drop: listed }); if (!found.sources.length) return null;
      db.prepare("INSERT INTO security_profiles (ip,at,until,data) VALUES (?,?,?,?) ON CONFLICT(ip) DO UPDATE SET at=excluded.at,until=excluded.until,data=excluded.data").run(ip, now(), now() + (whole ? DAY : HOUR), JSON.stringify(found));
      return { ...found, checkedAt: new Date(now()).toISOString() };
    })().catch(() => null).finally(() => asking.delete(ip));
    asking.set(ip, work); return work;
  }
  // The addresses that were not asked about yet, one after the other. One round at a time.
  let busy = false;
  async function catchUp(ips, most = 10) { if (busy || !on()) return; busy = true; try { for (const ip of ips.filter((item) => !known(item)).slice(0, most)) await check(ip); db.prepare("DELETE FROM security_profiles WHERE until<?").run(now() - 7 * DAY); } finally { busy = false; } }

  // A key is only saved when the service accepts it. Then the addresses are asked again, with the new source.
  async function save(source, value, by) {
    const info = Object.hasOwn(SOURCES, source) ? SOURCES[source] : null; if (!info) throw new ThreatProblem("Unknown service.");
    const key = String(value || "").trim(); if (!info.pattern.test(key)) throw new ThreatProblem(`That doesn't look like ${source === "abuseipdb" ? "an AbuseIPDB" : "a DB-IP"} key. Copy it from your ${info.label} account.`);
    if (source === "abuseipdb") await askAbuse(key, "8.8.8.8");
    else if (!readDbip(await askDbip(key, "/8.8.8.8"))) throw new ThreatProblem(DBIP_SAYS.RESTRICTED);
    put(info.slot, { key }, String(by || "setup page")); state[source] = { problem: null, until: 0 }; db.prepare("DELETE FROM security_profiles").run();
    audit("threat_key_saved", { actor: by, source }); return status();
  }
  function remove(source, by) { if (!Object.hasOwn(SOURCES, source)) throw new ThreatProblem("Unknown service."); db.prepare("DELETE FROM mcp_settings WHERE name=?").run(SOURCES[source].slot); state[source] = { problem: null, until: 0 }; db.prepare("DELETE FROM security_profiles").run(); audit("threat_key_removed", { actor: by, source }); return status(); }
  function status() {
    const keys = Object.fromEntries(Object.entries(SOURCES).map(([id, info]) => { const row = setting(info.slot), key = row?.value?.key; return [id, { label: info.label, on: Boolean(key), endsWith: key ? key.slice(-4) : null, savedAt: key ? row.at : null, savedBy: key ? row.by : null, today: today(id), perDay: THREAT_PER_DAY, problem: key ? state[id].problem : null }]; }));
    return { on: on(), keys, spamhaus: drop ? new Date(dropAt).toISOString().slice(0, 10) : null, problem: Object.values(keys).map((row) => row.problem).find(Boolean) || null };
  }
  return { on, check, known, catchUp, save, remove, status, start, updateDrop };
}
