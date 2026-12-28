// The PBX's own log, read for troubleshooting: SIP, trunk, DNS and TLS lines, without opening the PBX's pages.
//
// At its highest level the PBX writes down whole web requests, logins included, and media keys. Those are left out or
// blanked here, always, so a password never reaches an AI app through the log.
const FIRST = (row, names) => { for (const name of names) if (row[name] !== undefined && row[name] !== null && row[name] !== "") return row[name]; return ""; };

export function cleanLog(text) {
  return String(text ?? "")
    .replace(/^((?:proxy-)?authorization|cookie|set-cookie|x-api-key)\s*:.*$/gim, "$1: [hidden]")
    .replace(/\b(Basic|Bearer)\s+[A-Za-z0-9+/_=.~-]{6,}/g, "$1 [hidden]")
    .replace(/(["'][^"'\n]*(?:pass(?:word|wd)?|pwd|secret|token|api_?key|session|private|auth)[^"'\n]*["']\s*:\s*)(["'])(?:(?!\2)[^\n])*\2/gi, "$1$2[hidden]$2")
    .replace(/([?&;](?:password|pass|token|key|secret|session|auth)=)[^&\s;"]+/gi, "$1[hidden]")
    .replace(/\b(response|nonce|cnonce)="[^"]*"/gi, '$1="[hidden]"')
    .replace(/(a=crypto:\S+ \S+ inline:)\S+/gi, "$1[hidden]").replace(/(a=ice-pwd:)\S+/gi, "$1[hidden]")
    .replace(/\bsk-[A-Za-z0-9_*-]{8,}/g, "[hidden]")
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, "[hidden]");
}

// Every text in an answer, for the general read tools.
export const cleanLogDeep = (value) => typeof value === "string" ? cleanLog(value) : Array.isArray(value) ? value.map(cleanLogDeep) : value && typeof value === "object" ? Object.fromEntries(Object.entries(value).map(([key, item]) => [key, cleanLogDeep(item)])) : value;
export const LOG_READS = new Set(["get_rest_system_log", "get_rest_domain_domain_log", "get_rest_user_account_syslog"]);

const KINDS = /^(APP|SIP|TRUNK|TLS|DNS|MEDIA|SCRIPT|WEBSERVER|WEBCLIENT|GENERAL|REGISTER|EMAIL|ACME|LDAP|SNMP|TFTP|CONFIG|CRM|BILLING|RPS|SOAP|CSTA|MONGODB|PSTN)$/i;
// Some versions leave the kind out or call it something else. Web requests must still be recognized, to leave them out.
function kindOf(row, text) {
  const named = [FIRST(row, ["c", "category", "cat", "type", "class"]), ...Object.values(row)].map((value) => String(value ?? "").split(/\s/)[0]).find((value) => KINDS.test(value));
  if (named) return named.toUpperCase();
  return /^(?:HTTP: (?:Request|Return)|REST: |Request from \S+ for \/|Delete HTTP connection|Accept connection)/.test(text) ? "WEBSERVER" : "";
}
// Versions name the fields differently, so they are found by their usual names. Anything else is kept as text.
export function readLogRows(data) {
  if (data && typeof data.data === "string" && data.contentType) data = data.data;
  const list = Array.isArray(data) ? data : typeof data === "string" ? data.split(/\r?\n/) : Array.isArray(data?.text) ? data.text : typeof data?.text === "string" ? data.text.split(/\r?\n/) : Array.isArray(data?.log) ? data.log : Array.isArray(data?.logs) ? data.logs : Array.isArray(data?.content) ? data.content : Object.values(data || {});
  return list.filter((row) => row !== null && row !== undefined && row !== "").map((row) => {
    if (typeof row !== "object") return { at: null, time: "", level: null, kind: "", domain: "", text: String(row) };
    const when = FIRST(row, ["t", "time", "ts", "timestamp", "date"]), number = Number(when), at = Number.isFinite(number) && number > 1e9 ? (number > 1e12 ? number : number * 1000) : null;
    const body = FIRST(row, ["b", "body", "data", "content", "packet", "detail", "x"]), message = FIRST(row, ["m", "msg", "message", "text", "event"]);
    const known = message !== "" ? String(message) : JSON.stringify(row);
    return { at, time: at ? new Date(at).toISOString().slice(11, 23) : String(when), level: Number.isFinite(Number(FIRST(row, ["l", "level"]) || NaN)) ? Number(FIRST(row, ["l", "level"])) : null, kind: kindOf(row, known), domain: String(FIRST(row, ["d", "domain", "tenant"])).toLowerCase(), text: body !== "" ? `${known}\n${typeof body === "string" ? body : JSON.stringify(body)}` : known };
  });
}

// Encrypted bytes and keys say nothing to a reader, and keys must not leave the server.
const NOISE = /encrypted_input|\bencrypted (?:text|bytes)\b|\d+ encrypted bytes|\b(?:recv|send) key\b|(?:Handshake|App|Master|Traffic) (?:Key|Secret)\(|ICE\/STUN|STUN: Ignore|Processing rule|^Placeholder |has no permission|Did not find address book|inbound burst/i;
const WEB = new Set(["WEBSERVER"]);

export function pickLog(rows, { domain, contains, kinds, minutes, limit = 200, web = false, now = Date.now(), maxChars = 90_000 } = {}) {
  const words = String(contains || "").split(",").map((word) => word.trim().toLowerCase()).filter(Boolean), wanted = new Set((kinds || []).map((kind) => kind.toUpperCase())), since = minutes ? now - minutes * 60_000 : 0;
  const found = rows.filter((row) => {
    if (row.at && since && row.at < since) return false;
    if (WEB.has(row.kind) && !web && !wanted.has(row.kind)) return false;
    if (wanted.size && !wanted.has(row.kind)) return false;
    if (NOISE.test(row.text.split("\n")[0])) return false;
    // Lines of the PBX itself (DNS, TLS to a provider) carry no tenant, and are often the ones that explain a trunk.
    if (domain && row.domain && row.domain !== domain.toLowerCase()) return false;
    const all = `${row.kind} ${row.domain} ${row.text}`.toLowerCase();
    return !words.length || words.some((word) => all.includes(word));
  });
  const lines = []; let size = 0;
  for (const row of found.slice(-limit).reverse()) {
    const text = cleanLog(row.text).slice(0, 1500); size += text.length + 60;
    if (size > maxChars) break;
    lines.unshift({ time: row.time, ...(row.level !== null ? { level: row.level } : {}), kind: row.kind, ...(row.domain ? { domain: row.domain } : {}), text });
  }
  return { lines, matched: found.length, read: rows.length, left: found.length - lines.length };
}

// What the PBX writes down right now. Below 7 the lines that explain a failed connection are missing.
export function logLevels(config) {
  const level = (name) => { const value = Number(config?.[`log_event_${name}`]); return Number.isFinite(value) ? value : null; };
  const levels = { sip: level("sip"), trunk: level("trunk"), app: level("app"), tls: level("tls"), dns: level("dns"), media: level("media"), webserver: level("webserver") };
  return { levels, low: ["sip", "trunk", "tls", "dns"].filter((name) => levels[name] !== null && levels[name] < 7), exposesLogins: levels.webserver !== null && levels.webserver >= 7 };
}

// Lines are there, but all of them are older than the time asked for: the PBX has stopped logging, and more words or minutes won't help.
export function oldLogNote(rows, config, { minutes, now = Date.now() } = {}) {
  const newest = Math.max(0, ...rows.map((row) => row.at || 0));
  if (!newest || !minutes || newest >= now - minutes * 60_000) return "";
  return `The newest line in the PBX's log is from ${new Date(newest).toISOString().slice(0, 16).replace("T", " ")} UTC, so the PBX has not logged anything since. ${emptyLogNote(config).replace("The PBX's log is empty. ", "")}`;
}

// Vodia stops logging by itself after log_duration seconds, also when the levels still show 9. That looks like a broken log.
export function emptyLogNote(config) {
  const seconds = Number(config?.log_duration);
  const limit = Number.isFinite(seconds) && seconds > 0 ? ` (now ${seconds >= 3600 && seconds % 3600 === 0 ? `${seconds / 3600} hour${seconds === 3600 ? "" : "s"}` : `${Math.round(seconds / 60)} minutes`})` : "";
  return `The PBX's log is empty. The PBX stops logging by itself after a time limit${limit}, even when the levels stay high, so that is the likely reason. plan_sip_trace_logging starts it again for a while; then the person makes the call again.`;
}
