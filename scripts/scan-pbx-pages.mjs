// Reads the PBX's own web pages and lists every dropdown (with its choices) and every other
// field, then says which ones this MCP does not know yet. Read-only: it only does GET requests.
//
//   node scripts/scan-pbx-pages.mjs --url https://pbx.example.com --user admin --pass-env VODIA_PASS
//   node scripts/scan-pbx-pages.mjs --url ... --user ... --pass-env VODIA_PASS --pages ext.htm,attendant.htm
//   node scripts/scan-pbx-pages.mjs --url ... --user ... --pass-env VODIA_PASS --discover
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
  const links = [...new Set([...html.matchAll(/(?:href|src)\s*=\s*"([^"#?]*\.htm)(?:[?#][^"]*)?"/gi)].map((m) => m[1]))];
  return { selects, others, links };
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
  const res = await fetch(`${base}/tenant/${page}`, { headers: { Accept: "text/html", Authorization: auth, "User-Agent": "vodia-mcp-scan" }, signal: AbortSignal.timeout(30_000), redirect: "manual" });
  if (res.status >= 300) throw new Error(`HTTP ${res.status}${res.status < 400 ? "" : ""} (the PBX wanted a browser sign-in for ${page})`);
  return await res.text();
}

const DEFAULT_PAGES = ["ext.htm", "attendant.htm", "hunt.htm", "acd.htm", "conf.htm", "orbit.htm", "hoot.htm", "ivrnode.htm", "srvflag.htm", "callingcard.htm", "dialplan.htm", "tenant_settings.htm", "trunk.htm"];

async function main() {
  const out = resolve(arg("out", "."));
  const reports = [];
  const known = await knownNames();
  const file = arg("file");
  const pages = [];
  if (file) pages.push({ page: file, html: readFileSync(file, "utf8") });
  else {
    const base = arg("url").replace(/\/+$/, ""), user = arg("user"), pass = process.env[arg("pass-env", "VODIA_PASS")] || "";
    if (!base || !user || !pass) { console.error("Give --url, --user and the password in an environment variable (--pass-env NAME, default VODIA_PASS). Or use --file page.html."); process.exit(2); }
    const auth = `Basic ${Buffer.from(`${user}:${pass}`).toString("base64")}`;
    let list = arg("pages") ? arg("pages").split(",").map((s) => s.trim()).filter(Boolean) : DEFAULT_PAGES;
    const done = new Set();
    for (let i = 0; i < list.length && i < 60; i++) {
      const page = list[i]; if (done.has(page)) continue; done.add(page);
      try {
        const html = await getPage(base, page, auth); pages.push({ page, html });
        if (arg("discover") === "true") for (const l of parsePage(html).links) { const n = l.replace(/^.*\//, ""); if (/^[\w-]+\.htm$/.test(n) && !done.has(n) && !list.includes(n)) list.push(n); }
      } catch (e) { reports.push({ page, error: String(e.message || e) }); }
    }
  }
  for (const { page, html } of pages) {
    const p = parsePage(html);
    reports.push({
      page,
      dropdowns: p.selects.map((s) => ({ ...s, inMcp: known.hasList(s.id), knownField: known.has(s.id) })),
      otherFields: p.others.map((f) => ({ ...f, knownField: known.has(f.id) })),
    });
  }
  mkdirSync(out, { recursive: true });
  writeFileSync(resolve(out, "scan-report.json"), JSON.stringify(reports, null, 2));
  const md = ["# PBX page scan", ""];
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
  console.log(`\nSaved ${resolve(out, "scan-report.md")} and scan-report.json`);
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
