// The threat check: is a blocked or flooding address a known attacker, a VPN or a proxy? Asked at DB-IP's paid API
// (Extended plan), with the key a person typed on the setup page. Without a key nothing here runs.
//
// This is the one part of the security watch that sends an address to someone else. So it is only used for addresses
// the PBX blocked or that flood it, never for a phone, trunk, person or this server. An answer is kept for a week.
import { isIP } from "node:net";
import { addressOf, isPrivate } from "./geo-v1.js";

const API = "https://api.db-ip.com/v2", DAY = 86_400_000, KEEP = 7 * DAY, SLOT = "threat-key:db-ip";
export const THREAT_PER_DAY = 500; // so an attack from thousands of addresses can't use up the plan
export class ThreatProblem extends Error {}

const FLAGS = { "anonymous-proxy": "anonymous proxy", "fake-crawler": "fake search engine", "port-scan": "scans ports", "attack-source": "known attack source", bot: "bot" };
// What DB-IP said, in words. Only expected values get through.
export function readThreat(data) {
  const level = ["low", "medium", "high"].includes(data?.threatLevel) ? data.threatLevel : null; if (!level) return null;
  const type = ["http", "vpn", "tor"].includes(data.proxyType) ? data.proxyType : "", why = [];
  if (data.isProxy === true) why.push({ vpn: "VPN", tor: "Tor", http: "web proxy" }[type] || "proxy");
  if (data.isCrawler === true) why.push("search engine or crawler");
  for (const flag of Array.isArray(data.threatDetails) ? data.threatDetails.slice(0, 20) : []) {
    const [, name, about] = /^([a-z-]{2,30})(?::([a-z0-9 _.-]{1,30}))?$/i.exec(String(flag)) || []; if (!name) continue;
    const text = name === "attack-target" && about ? `attacks ${about}` : name === "bot-type" && about ? `${about} bot` : FLAGS[name];
    if (text && !(text === "anonymous proxy" && data.isProxy === true) && !why.includes(text)) why.push(text);
  }
  return { level, why: why.slice(0, 6), usage: ["hosting", "corporate", "consumer", "reserved"].includes(data.usageType) ? data.usageType : "" };
}
export const threatText = (threat) => threat ? `Threat level ${threat.level}${threat.why.length ? `: ${threat.why.join(", ")}` : ""}` : "";

const SAYS = { INVALID_KEY: "DB-IP does not know this key.", EXPIRED: "This DB-IP key has expired.", RESTRICTED: "This DB-IP plan does not include the threat data. It is in the Extended plan.", OVER_QUERY_LIMIT: "The DB-IP plan's lookups for today are used up.", UNAVAILABLE: "DB-IP is not available right now." };

export function createThreatCheck({ db, audit = () => {}, get = fetch, now = () => Date.now() }) {
  db.exec(`CREATE TABLE IF NOT EXISTS security_threats (ip TEXT PRIMARY KEY, at INTEGER NOT NULL, data TEXT NOT NULL) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS mcp_settings (name TEXT PRIMARY KEY, value TEXT NOT NULL, changed_at INTEGER NOT NULL, changed_by TEXT NOT NULL)`);
  const saved = () => { const row = db.prepare("SELECT value,changed_at,changed_by FROM mcp_settings WHERE name=?").get(SLOT); if (!row) return null; try { return { key: JSON.parse(row.value).key, at: row.changed_at, by: row.changed_by }; } catch { return null; } };
  let problem = null, quietUntil = 0, today = { day: "", count: 0 }; const asking = new Map();
  try { today = JSON.parse(db.prepare("SELECT value FROM mcp_settings WHERE name='threat-count'").get()?.value || "null") || today; } catch {}
  const count = () => { const day = new Date(now()).toISOString().slice(0, 10); if (today.day !== day) today = { day, count: 0 }; return today.count; };

  // The key is part of the address, as DB-IP wants it. So no address, reply or error text is ever logged or shown.
  async function ask(key, path = "") {
    let reply; try { reply = await get(`${API}/${encodeURIComponent(key)}${path}`, { signal: AbortSignal.timeout(6000), redirect: "error", headers: { accept: "application/json" } }); } catch { throw Object.assign(new ThreatProblem("DB-IP could not be reached from this server."), { code: "UNREACHABLE" }); }
    let data = null; try { data = JSON.parse((await reply.text()).slice(0, 20_000)); } catch {}
    if (!data || typeof data !== "object") throw Object.assign(new ThreatProblem("DB-IP gave an answer that could not be read."), { code: "UNREADABLE" });
    if (data.errorCode || !reply.ok) { const code = Object.hasOwn(SAYS, data.errorCode) ? data.errorCode : "OTHER"; throw Object.assign(new ThreatProblem(SAYS[code] || "DB-IP refused the lookup."), { code }); }
    return data;
  }
  const known = (value) => { const ip = addressOf(value), row = ip && db.prepare("SELECT at,data FROM security_threats WHERE ip=?").get(ip); if (!row || now() - row.at > KEEP) return null; try { return { ...JSON.parse(row.data), checkedAt: new Date(row.at).toISOString() }; } catch { return null; } };
  const on = () => Boolean(saved()?.key);

  // One address. Gives what is on file, or asks once. Never throws: no answer is null.
  async function check(value) {
    const ip = addressOf(value); if (!ip || isPrivate(ip) || !isIP(ip)) return null;
    const have = known(ip); if (have) return have;
    if (asking.has(ip)) return asking.get(ip);
    const key = saved()?.key; if (!key || now() < quietUntil || count() >= THREAT_PER_DAY) return null;
    const work = (async () => {
      count(); today.count += 1; db.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES ('threat-count',?,?,'server') ON CONFLICT(name) DO UPDATE SET value=excluded.value,changed_at=excluded.changed_at").run(JSON.stringify(today), now());
      try {
        const threat = readThreat(await ask(key, `/${ip}`)); if (!threat) throw Object.assign(new ThreatProblem(SAYS.RESTRICTED), { code: "RESTRICTED" });
        db.prepare("INSERT INTO security_threats (ip,at,data) VALUES (?,?,?) ON CONFLICT(ip) DO UPDATE SET at=excluded.at,data=excluded.data").run(ip, now(), JSON.stringify(threat)); problem = null;
        return { ...threat, checkedAt: new Date(now()).toISOString() };
      } catch (error) {
        const why = error instanceof ThreatProblem ? error.message : "The threat check failed.";
        if (why !== problem) audit("threat_check_failed", { reason: why });
        problem = why;
        quietUntil = now() + (error.code === "OVER_QUERY_LIMIT" ? DAY - now() % DAY : ["INVALID_KEY", "EXPIRED", "RESTRICTED"].includes(error.code) ? 6 * 3_600_000 : 5 * 60_000);
        return null;
      } finally { asking.delete(ip); }
    })();
    asking.set(ip, work); return work;
  }
  // The addresses that were not asked about yet, a few at a time.
  async function catchUp(ips, most = 20) { for (const ip of ips.filter((item) => !known(item)).slice(0, most)) { if (!on() || now() < quietUntil) break; await check(ip); } db.prepare("DELETE FROM security_threats WHERE at<?").run(now() - KEEP); }

  // A key is only saved when DB-IP accepts it and its plan has the threat data.
  async function save(value, by) {
    const key = String(value || "").trim();
    if (!/^[A-Za-z0-9_-]{8,128}$/.test(key)) throw new ThreatProblem("That doesn't look like a DB-IP key. Copy it from your DB-IP account.");
    const plan = await ask(key); if (plan.status === "canceled") throw new ThreatProblem("This DB-IP plan is canceled.");
    if (!readThreat(await ask(key, "/8.8.8.8"))) throw new ThreatProblem(SAYS.RESTRICTED);
    db.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES (?,?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,changed_at=excluded.changed_at,changed_by=excluded.changed_by").run(SLOT, JSON.stringify({ key }), now(), String(by || "setup page"));
    problem = null; quietUntil = 0; audit("threat_key_saved", { actor: by }); return status();
  }
  function remove(by) { db.prepare("DELETE FROM mcp_settings WHERE name=?").run(SLOT); problem = null; quietUntil = 0; audit("threat_key_removed", { actor: by }); return status(); }
  function status() { const row = saved(); return { on: Boolean(row?.key), endsWith: row?.key ? row.key.slice(-4) : null, savedAt: row?.at || null, savedBy: row?.by || null, today: count(), perDay: THREAT_PER_DAY, problem }; }
  return { on, check, known, catchUp, save, remove, status };
}
