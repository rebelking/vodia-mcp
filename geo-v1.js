// Where an address is, and whose network it is on. Looked up in two files on this server, so an address is never sent
// to a lookup service. It is a country, not a street: phones on mobile data or a VPN show where that network is.
//
// The files are DB-IP's free "Lite" ones (IP Geolocation by DB-IP, https://db-ip.com, CC BY 4.0). They come out every
// month, and this server downloads them itself. VODIA_GEO=off turns the download off, for a server without internet.
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { isIP } from "node:net";
import { gunzipSync } from "node:zlib";
import { Reader } from "mmdb-lib";

const FILES = { country: "dbip-country-lite", asn: "dbip-asn-lite" }, MAX_BYTES = 120_000_000, MONTH = 32 * 86_400_000;
const SOURCE = "https://download.db-ip.com/free";
const readers = { country: null, asn: null };
let info = { ready: false, date: null, error: null };

const names = new Intl.DisplayNames(["en"], { type: "region" });
export const countryName = (code) => { try { return /^[A-Z]{2}$/.test(code || "") ? names.of(code) || code : ""; } catch { return code; } };

// "tls:73.1.2.3:5061", "[2606::1]", "73.1.2.3:57234" and "73.1.2.3" are all the address in them.
export function addressOf(value) {
  let text = String(value ?? "").trim().replace(/^(?:udp|tcp|tls|ws|wss|sip|http|https):/i, "");
  text = /^\[([^\]]+)\]/.exec(text)?.[1] ?? (isIP(text) ? text : text.replace(/:\d+$/, ""));
  text = text.replace(/^::ffff:(?=\d+\.)/i, "");
  return isIP(text) ? text.toLowerCase() : "";
}
const PRIVATE = /^(?:0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1$|::$|f[cd][0-9a-f]{2}:|fe[89ab][0-9a-f]:)/i;
export const isPrivate = (ip) => PRIVATE.test(String(ip || ""));

export function locate(value) {
  const ip = addressOf(value), read = (kind) => { try { return readers[kind]?.get(ip) || null; } catch { return null; } };
  if (!ip) return { ip: "", country: "", countryName: "", network: "" };
  if (isPrivate(ip)) return { ip, country: "", countryName: "Private network", network: "", private: true };
  const code = String(read("country")?.country?.iso_code || "").toUpperCase(), country = /^[A-Z]{2}$/.test(code) && code !== "ZZ" ? code : "", net = read("asn");
  return { ip, country, countryName: countryName(country) || (readers.country ? "Unknown country" : "Location not loaded yet"), network: net?.autonomous_system_organization ? `${net.autonomous_system_organization} (AS${net.autonomous_system_number})` : "" };
}
// The local files know where a network is registered. The threat check can know where its servers are, which is often
// another country for a hosting company. Both are said then, so the country doesn't mislead.
export const serversIn = (row) => row?.threat?.country && row.countryName && row.threat.country !== row.countryName ? row.threat.country : "";
export const countryText = (row) => serversIn(row) ? `Servers in ${serversIn(row)}, registered in ${row.countryName}` : row?.countryName || "";
export const geoStatus = () => ({ ...info });

// "192.0.2.0" with mask 24 holds "192.0.2.9". The PBX counts the port into the mask (48 is 32 plus 16), so more than 32 is one address.
export function inRange(ip, range, mask) {
  const base = addressOf(range); if (!ip || !base) return false;
  if (isIP(ip) !== 4 || isIP(base) !== 4) return ip === base;
  const bits = Math.min(32, Math.max(0, Number(mask ?? 32))), number = (text) => text.split(".").reduce((sum, part) => sum * 256 + Number(part), 0);
  return bits === 0 || Math.floor(number(ip) / 2 ** (32 - bits)) === Math.floor(number(base) / 2 ** (32 - bits));
}

export function useGeoFiles(dir) {
  for (const kind of Object.keys(FILES)) { const file = join(dir, `${kind}.mmdb`); try { readers[kind] = existsSync(file) ? new Reader(readFileSync(file)) : null; } catch { readers[kind] = null; } }
  info = { ready: Boolean(readers.country), date: readers.country ? new Date(readers.country.metadata.buildEpoch).toISOString().slice(0, 10) : null, error: null };
  return info;
}

const monthsBack = (now, count) => { const at = new Date(now); at.setUTCDate(1); at.setUTCMonth(at.getUTCMonth() - count); return at.toISOString().slice(0, 7); };
// This month's file, or last month's in the first days before the new one is out. A bad download never replaces a good file.
export async function updateGeoFiles(dir, { now = Date.now(), get = fetch, source = SOURCE } = {}) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  for (const [kind, name] of Object.entries(FILES)) {
    const file = join(dir, `${kind}.mmdb`);
    if (existsSync(file) && now - statSync(file).mtimeMs < MONTH) continue;
    let why = "";
    for (const month of [monthsBack(now, 0), monthsBack(now, 1)]) {
      try {
        const reply = await get(`${source}/${name}-${month}.mmdb.gz`, { signal: AbortSignal.timeout(120_000) });
        if (!reply.ok) { why = `HTTP ${reply.status}`; await reply.body?.cancel?.(); continue; }
        const data = gunzipSync(Buffer.from(await reply.arrayBuffer()), { maxOutputLength: MAX_BYTES });
        if (!new Reader(data).get("8.8.8.8")) { why = "the file could not be used"; continue; }
        writeFileSync(`${file}.tmp`, data, { mode: 0o600 }); chmodSync(`${file}.tmp`, 0o600); renameSync(`${file}.tmp`, file); why = ""; break;
      } catch (error) { why = String(error?.message || error).slice(0, 160); }
    }
    if (why) { useGeoFiles(dir); info.error = why; throw new Error(`The location files could not be downloaded: ${why}`); }
  }
  return useGeoFiles(dir);
}

// Loads what is there, and looks for newer files once a day.
export function startGeo({ dir, audit = () => {}, everyMs = 86_400_000 }) {
  useGeoFiles(dir);
  if (process.env.VODIA_GEO === "off") { info.error = info.ready ? null : "The download is turned off on this server."; return { stop() {} }; }
  const look = () => updateGeoFiles(dir).catch((error) => audit("geo_files_not_updated", { reason: String(error?.message || error).slice(0, 200) }));
  const first = setTimeout(look, 5000), timer = setInterval(look, everyMs); first.unref?.(); timer.unref?.();
  return { stop() { clearTimeout(first); clearInterval(timer); } };
}
