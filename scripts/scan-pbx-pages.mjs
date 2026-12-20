// Reads the PBX's own web pages and lists every dropdown (with its choices) and every other
// field, then says which ones this MCP does not know yet. Read-only: it only does GET requests.
//
//   node scripts/scan-pbx-pages.mjs --url https://pbx.example.com --user admin --pass-env VODIA_PASS
//   node scripts/scan-pbx-pages.mjs --url ... --user ... --pass-env VODIA_PASS --pages ext.htm,attendant.htm
//   node scripts/scan-pbx-pages.mjs --url ... --user ... --pass-env VODIA_PASS --discover
//   (with no --pages it reads every known edit page: extensions, attendants, ring groups, queues, conferences, trunks, tenant and system settings...)
//   node scripts/scan-pbx-pages.mjs --url ... --user ... --pass-env VODIA_PASS --deep
//   (--deep: second pass. Follows every link to more pages, finds the lists a page fills in after it opens, reads them (GET only),
//    and lists every page it could not open, so nothing is missed silently. Writes scan-live-lists.json too.)
//   node scripts/scan-pbx-pages.mjs --file saved-page.html        (a page saved from the browser; no login)
//
// Writes scan-report.json and scan-report.md in the current folder (or --out DIR).
// The password is read from an environment variable so it never appears in a command line or the report.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const arg = (name, fallback = "") => { const i = process.argv.indexOf(`--${name}`); return i < 0 ? fallback : (process.argv[i + 1]?.startsWith("--") || process.argv[i + 1] === undefined ? "true" : process.argv[i + 1]); };

const decode = (s) => String(s ?? "").replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&").replace(/\s+/g, " ").trim();
const attr = (tag, name) => { const m = new RegExp(`\\s${name}\\s*=\\s*("([^"]*)"|'([^']*)'|([^\\s>]+))`, "i").exec(tag); return m ? decode(m[2] ?? m[3] ?? m[4]) : ""; };

export function parsePage(html) {
  const selects = [];
  for (const m of html.matchAll(/<(?:pbx-)?select\b([^>]*)>([\s\S]*?)<\/(?:pbx-)?select>/gi)) {
    const id = attr(m[1], "id") || attr(m[1], "name");
    if (!id) continue;
    const choices = [...m[2].matchAll(/<option\b([^>]*)>([\s\S]*?)<\/option>/gi)].map((o) => ({ value: attr(o[1], "value"), label: decode(o[2].replace(/<[^>]*>/g, "")) }));
    selects.push({ id, choices, filledLater: choices.length === 0 });
  }
  const others = [];
  const seen = new Set(selects.map((s) => s.id));
  for (const m of html.matchAll(/<(input|textarea)\b([^>]*)>/gi)) {
    const id = attr(m[2], "id") || attr(m[2], "name");
    const type = m[1].toLowerCase() === "textarea" ? "textarea" : (attr(m[2], "type") || "text").toLowerCase();
    if (!id || seen.has(id) || ["submit", "button", "hidden", "file", "search"].includes(type)) continue;
    seen.add(id); others.push({ id, type });
  }
  const labels = {};
  for (const m of html.matchAll(/<label\b([^>]*)>([\s\S]*?)<\/label>/gi)) { const f = attr(m[1], "for"); const t = decode(m[2].replace(/<[^>]*>/g, "")); if (f && t && !labels[f]) labels[f] = t; }
  for (const x of [...selects, ...others]) if (labels[x.id]) x.label = labels[x.id];
  const links = [...new Set([...html.matchAll(/(?:href|src)\s*=\s*"([^"#?]*\.htm)(?:[?#][^"]*)?"/gi)].map((m) => m[1]))];
  return { selects, others, links, labels };
}

async function knownNames() {
  const known = new Set();
  const api = readFileSync(resolve(root, "generated/api-catalog.json"), "utf8");
  const fields = JSON.parse(readFileSync(resolve(root, "generated/field-catalog.json"), "utf8")).fields.map((f) => f.field);
  fields.forEach((f) => known.add(f));
  let lists = new Set();
  try { const src = readFileSync(resolve(root, "admin.js"), "utf8"); const block = src.slice(src.indexOf("const FIELD_LISTS"), src.indexOf("const FIELD_LISTS") + 6000); for (const m of block.matchAll(/^\s{2}(\w+):\s*\{/gm)) lists.add(m[1]); } catch {}
  return { has: (n) => known.has(n) || api.includes(`"${n}"`), hasList: (n) => lists.has(n) };
}

async function getPage(base, page, auth) {
  const res = await fetch(`${base}/${page.includes("/") ? page : `tenant/${page}`}`, { headers: { Accept: "text/html", Authorization: auth, "User-Agent": "vodia-mcp-scan" }, signal: AbortSignal.timeout(30_000), redirect: "manual" });
  if (res.status >= 300) throw new Error(`HTTP ${res.status}${res.status < 400 ? "" : ""} (the PBX wanted a browser sign-in for ${page})`);
  return await res.text();
}

// Real edit pages seen on PBX 70.10. They are templates: the same page serves every account, so no example account is needed.
const EDIT_PAGES = ["tenant/ext.htm", "tenant/exta.htm", "tenant/extb.htm", "tenant/exte.htm", "tenant/att.htm", "tenant/hunt.htm", "tenant/acd.htm", "tenant/acd2.htm", "tenant/acd3.htm", "tenant/acd4.htm", "tenant/acd6.htm", "tenant/acd7.htm", "tenant/acd8.htm", "tenant/acd9.htm", "tenant/conf.htm", "tenant/orbit.htm", "tenant/srvflag.htm", "tenant/callcard.htm", "tenant/colines.htm", "tenant/ivrnode.htm", "tenant/ivrnode2.htm", "tenant/ptt.htm", "tenant/dialplan_edit.htm", "tenant/did.htm", "tenant/settings.htm", "tenant/sms.htm", "tenant/pms.htm", "tenant/mailbox.htm", "tenant/moh.htm", "tenant/audiofiles.htm", "tenant/buttons.htm", "tenant/feature_codes.htm", "tenant/locations.htm", "tenant/macs.htm", "tenant/teams.htm", "tenant/crm.htm", "tenant/msgs.htm", "tenant/logo.htm", "tenant/texts.htm", "tenant/usr_control.htm", "tenant/usr_texts.htm", "tenant/ext_user_portal.htm", "admin/settings.htm", "admin/sipsettings.htm", "admin/rtpsettings.htm", "admin/security.htm", "admin/email.htm", "admin/pnp_settings.htm", "admin/recording.htm", "admin/ports.htm", "admin/dns.htm", "admin/failover.htm", "admin/cluster.htm", "admin/certificate.htm", "admin/license.htm"];
const DEFAULT_PAGES = EDIT_PAGES;

const CHROME = /^(tz$|lang_|did-numbers|sms-numbers|actionSelect|keySelector|addKeySelector|editKeySelector|search-user|add-trunk|add-user|mac$|vendor|model|teams-user-select|edit-|new-|translation|ai-chat|lookup-page|page-size|pagesize|inbound-page|outbound-page|dir|link-search|slideOver|filter)/i;
// Dropdowns that come back empty only because the tenant has nothing to put in them yet.
// Tells a person what to create so the next scan can see the choices.
const NEEDS = {
  melody: "an uploaded ring melody (Audio files page, not a ringback)", melodyt: "an uploaded ring melody (Audio files page, not a ringback)", melodyh: "an uploaded ring melody (Audio files page, not a ringback)",
  rf: "an uploaded ringback file (Audio files page, type Ringback)", rb: "an uploaded ringback file (Audio files page, type Ringback)", rbb: "an uploaded ringback file (Audio files page, type Ringback)",
  dp: "at least one dial plan", dial_plan: "at least one dial plan", default_dialplan: "at least one dial plan", callback_dialplan: "at least one dial plan", roomdp: "at least one dial plan", roomdp0: "at least one dial plan", roomdp1: "at least one dial plan", dialplan: "at least one dial plan",
  location: "at least one location", default_location: "at least one location",
  moh: "an uploaded music-on-hold set", wakeup_acd: "at least one call queue (ACD)",
  flag0: "at least one service flag", flag1: "at least one service flag", flag2: "at least one service flag", flag3: "at least one service flag", flag4: "at least one service flag", flag5: "at least one service flag", flag6: "at least one service flag", flag7: "at least one service flag", flag8: "at least one service flag", flag9: "at least one service flag", ctrlflag: "at least one service flag", callback_flag: "at least one service flag", dndflag: "at least one service flag", "flag-category": "at least one service flag",
  trunk: "at least one SIP trunk", account: "at least one extension or other account", page: "at least one paging group", epage: "at least one paging group",
  audio1: "an uploaded general audio file (Audio files page)", audio2: "an uploaded general audio file (Audio files page)", start_page_audio: "an uploaded general audio file (Audio files page)", end_page_audio: "an uploaded general audio file (Audio files page)", efile: "an uploaded general audio file (Audio files page)",
  first_lang: "an extra IVR language installed on the system", second_lang: "an extra IVR language installed on the system", language: "an extra IVR language installed on the system",
  default_wuc: "a call queue wrap-up category (queue Categories page)", parm1: "a call queue wrap-up category (queue Categories page)", parm2: "a call queue wrap-up category (queue Categories page)", parm3: "a call queue wrap-up category (queue Categories page)", parm4: "a call queue wrap-up category (queue Categories page)", parm5: "a call queue wrap-up category (queue Categories page)",
  copyTenant: "a second tenant to copy to", locale_tones: "an extra tone scheme (only the default exists)",
};


// Second pass: the REST addresses a page's own script reads after it opens (ring melodies, dial plans, locations...).
// Pages the crawl never opens by following a link, even though a GET only draws a page: anything that sounds like an action.
export const SKIP_CRAWL = /(?:^|\/)(?:reboot|restart|shutdown|logout|signout|snapshot|setup|upgrade|swupdate|delete|reset|wipe)[\w-]*\.htm$/i;
const SECRET_PATH = /pass|secret|token|key|credential|pin\b|cookie|session|auth/i;
export function extractRestPaths(html) {
  const found = new Set();
  for (const m of String(html).matchAll(/["'`]((?:\.\.?\/|\/)?rest\/[^"'`\s<>]+)["'`]/g)) found.add(m[1].replace(/^\.?\.?\//, "").replace(/^\//, ""));
  return [...found];
}
export function fillPath(path, host) {
  const p = path.replace(/\$\{\s*(?:domain|host|tenant|domainName)\s*\}/gi, host).replace(/\{(?:domain|host|tenant)\}/gi, host);
  return /\$\{|\{[^}]*\}|["'+]/.test(p) ? null : p;
}
export function listChoices(json) {
  const rows = Array.isArray(json) ? json : Array.isArray(json?.list) ? json.list : json && typeof json === "object" ? Object.values(json) : [];
  const out = [];
  for (const row of rows.slice(0, 300)) {
    if (row && typeof row === "object") { const value = row.value ?? row.id ?? row.name; const label = row.name ?? row.label ?? row.title ?? value; if (value !== undefined && value !== null) out.push({ value: String(value), label: String(label ?? "") }); }
    else if (row !== undefined && row !== null) out.push({ value: String(row), label: String(row) });
  }
  return out;
}
// Lists the extension page loads after it opens, seen in a real browser capture; the page script builds these addresses at run time, so reading its text misses them.
export const KNOWN_LIVE_LISTS = ["groups", "dialplans", "moh", "audiofiles", "ringtones/en", "locations", "did"];
async function readLiveLists(base, pages, auth, domain) {
  const host = domain || new URL(base).host, seen = new Map(), result = { lists: {}, needsAccount: [], skipped: [] };
  for (const { page, html } of pages) {
    for (const raw of extractRestPaths(html)) {
      const path = fillPath(raw, host);
      if (!path) { result.needsAccount.push({ page, path: raw }); continue; }
      if (SECRET_PATH.test(path)) { result.skipped.push({ page, path, why: "name looks like a secret" }); continue; }
      if (seen.has(path)) { seen.get(path).pages.push(page); continue; }
      const entry = { pages: [page] }; seen.set(path, entry);
      try {
        const res = await fetch(`${base}/${path}`, { method: "GET", headers: { Accept: "application/json", Authorization: auth, "User-Agent": "vodia-mcp-scan" }, signal: AbortSignal.timeout(30_000), redirect: "manual" });
        if (res.status >= 300) { entry.error = `HTTP ${res.status}`; continue; }
        const text = await res.text();
        try { entry.choices = listChoices(JSON.parse(text)); } catch { entry.error = "not JSON"; }
      } catch (e) { entry.error = String(e.message || e); }
    }
  }
  for (const name of KNOWN_LIVE_LISTS) {
    const path = `rest/domain/${host}/${name}`;
    if (seen.has(path)) continue;
    const entry = { pages: ["(known list)"] }; seen.set(path, entry);
    try {
      const res = await fetch(`${base}/${path}`, { method: "GET", headers: { Accept: "application/json", Authorization: auth, "User-Agent": "vodia-mcp-scan" }, signal: AbortSignal.timeout(30_000), redirect: "manual" });
      if (res.status >= 300) { entry.error = `HTTP ${res.status}`; continue; }
      try { entry.choices = listChoices(JSON.parse(await res.text())); } catch { entry.error = "not JSON"; }
    } catch (e) { entry.error = String(e.message || e); }
  }
  for (const [path, entry] of seen) result.lists[path] = entry;
  return result;
}
async function main() {
  const out = resolve(arg("out", "."));
  const reports = [];
  const known = await knownNames();
  const file = arg("file");
  const pages = []; let live = null;
  if (file) pages.push({ page: file, html: readFileSync(file, "utf8") });
  else {
    const base = arg("url").replace(/\/+$/, ""), user = arg("user"), pass = process.env[arg("pass-env", "VODIA_PASS")] || "";
    if (!base || !user || !pass) { console.error("Give --url, --user and the password in an environment variable (--pass-env NAME, default VODIA_PASS). Or use --file page.html."); process.exit(2); }
    const auth = `Basic ${Buffer.from(`${user}:${pass}`).toString("base64")}`;
    let list = arg("pages") ? arg("pages").split(",").map((s) => s.trim()).filter(Boolean) : DEFAULT_PAGES;
    const deep = arg("deep") === "true", cap = deep ? 250 : 60, done = new Set();
    if (deep && !arg("pages")) for (const seed of ["tenant/index.htm", "tenant/extensions_list.htm", "tenant/sip_trunks.htm", "tenant/groups.htm", "tenant/adrbook.htm", "tenant/peering.htm", "tenant/pnpparm.htm", "tenant/actionurl.htm", "tenant/changelog.htm", "tenant/logfile.htm", "tenant/recordings.htm", "admin/index.htm", "admin/domains.htm", "admin/trunks.htm", "admin/status.htm"]) if (!list.includes(seed)) list.push(seed);
    for (let i = 0; i < list.length && i < cap; i++) {
      const page = list[i]; if (done.has(page)) continue; done.add(page);
      try {
        const html = await getPage(base, page, auth); pages.push({ page, html });
        if (arg("discover") === "true" || deep) for (const l of parsePage(html).links) { const n = l.replace(/^\.?\/?/, ""), full = n.includes("/") ? n : `${page.includes("/") ? page.split("/")[0] : "tenant"}/${n}`; if (/^[\w-]+(?:\/[\w-]+)?\.htm$/.test(n) && !SKIP_CRAWL.test(full) && !done.has(full) && !list.includes(full) && !list.includes(n)) list.push(full); }
      } catch (e) { reports.push({ page, error: String(e.message || e) }); }
    }
    if (deep) live = await readLiveLists(base, pages, auth, arg("domain", ""));
  }
  for (const { page, html } of pages) {
    const p = parsePage(html);
    reports.push({
      page,
      dropdowns: p.selects.map((s) => ({ ...s, inMcp: known.hasList(s.id), knownField: known.has(s.id) })),
      otherFields: p.others.map((f) => ({ ...f, knownField: known.has(f.id) })),
    });
  }
  const merged = {};
  for (const r of reports) for (const f of [...(r.dropdowns || []), ...(r.otherFields || [])]) { (merged[f.id] ||= { pages: [] }).pages.push(r.page); if (f.choices) merged[f.id].choices = f.choices; if (f.label) merged[f.id].label = f.label; if (f.type) merged[f.id].type = f.type; }
  mkdirSync(out, { recursive: true });
  if (live) writeFileSync(resolve(out, "scan-live-lists.json"), JSON.stringify(live, null, 2));
  writeFileSync(resolve(out, "scan-fields.json"), JSON.stringify(merged, null, 2));
  const needs = [];
  for (const r of reports) {
    if (r.error) { needs.push({ page: r.page, field: "(whole page)", needs: `a way to read it: ${r.error}. Check the login can open this page, or save the page from the browser and run with --file` }); continue; }
    for (const d of r.dropdowns) if ((d.filledLater || (d.choices.length === 1 && d.choices[0].value === "")) && !CHROME.test(d.id)) needs.push({ page: r.page, field: d.id, label: d.label, needs: NEEDS[d.id] || "something to fill this list. I could not tell what: tell me, or make one on the PBX and scan again" });
  }
  const grouped = new Map();
  for (const n of needs) { const k = `${n.field}|${n.needs}`; if (!grouped.has(k)) grouped.set(k, { ...n, pages: [] }); grouped.get(k).pages.push(n.page); }
  const uniqueNeeds = [...grouped.values()];
  writeFileSync(resolve(out, "scan-report.json"), JSON.stringify(reports, null, 2));
  writeFileSync(resolve(out, "scan-needs.json"), JSON.stringify(needs, null, 2));
  const md = ["# PBX page scan", ""];
  const notOpened = reports.filter((r) => r.error);
  if (live) {
    md.push("## Second pass", "", `Pages opened: ${pages.length}. Pages it could not open: ${notOpened.length}.`);
    for (const r of notOpened) md.push(`- ${r.page}: ${r.error}`);
    const lists = Object.entries(live.lists), good = lists.filter(([, e]) => e.choices), empty = good.filter(([, e]) => !e.choices.length), failed = lists.filter(([, e]) => e.error);
    md.push("", `Lists the pages fill in after they open: ${lists.length} read. ${good.length - empty.length} had choices, ${empty.length} were empty (create one on the PBX, then scan again), ${failed.length} failed.`);
    for (const [path, e] of empty) md.push(`- empty: ${path} (${e.pages.join(", ")})`);
    for (const [path, e] of failed) md.push(`- failed: ${path}: ${e.error}`);
    if (live.needsAccount.length) md.push("", `Lists that need a real account to read (not read): ${[...new Set(live.needsAccount.map((n) => n.path))].length}. They are in scan-live-lists.json.`);
    md.push("");
  }
  if (uniqueNeeds.length) {
    md.push("## What to create on the PBX, then scan again", "", "These lists were empty. Create each thing once, and every list below it fills in on the next scan.", "");
    const byThing = new Map();
    for (const n of uniqueNeeds) { if (!byThing.has(n.needs)) byThing.set(n.needs, []); byThing.get(n.needs).push(n); }
    for (const [thing, list] of byThing) {
      md.push(`- **${thing}**: fills ${list.map((n) => n.label ? `${n.field} (${n.label})` : n.field).join(", ")}`);
    }
    md.push("");
  } else md.push("Every list had its choices. Nothing more is needed.", "");
  for (const r of reports) {
    md.push(`## ${r.page}`);
    if (r.error) { md.push(`Could not read: ${r.error}`, ""); continue; }
    const missing = r.dropdowns.filter((d) => !d.inMcp && !d.filledLater);
    const later = r.dropdowns.filter((d) => d.filledLater);
    md.push(`${r.dropdowns.length} dropdowns, ${r.otherFields.length} other fields. Dropdowns the MCP does not offer yet: ${missing.length}. Fields it does not know at all: ${[...r.dropdowns, ...r.otherFields].filter((f) => !f.knownField && !f.inMcp).length}.`, "");
    for (const d of missing) md.push(`- **${d.id}**: ${d.choices.map((c) => `${c.label || "(blank)"} = \`${c.value}\``).join("; ")}`);
    if (later.length) md.push("", `Filled in by the page after it loads (needs its own lookup): ${later.map((d) => d.id).join(", ")}`);
    const unknown = [...r.dropdowns, ...r.otherFields].filter((f) => !f.knownField && !f.inMcp).map((f) => f.id);
    if (unknown.length) md.push("", `Unknown to the MCP: ${unknown.join(", ")}`);
    md.push("");
  }
  writeFileSync(resolve(out, "scan-report.md"), md.join("\n"));
  console.log(md.join("\n"));
  console.log(`\nSaved ${resolve(out, "scan-report.md")}, scan-report.json and scan-fields.json (every field once, with its page, label and choices)`);
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
