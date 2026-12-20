// The PBX at a glance: what an administrator wants to see first, as a few tiles and a short
// "needs attention" list, not every number the PBX has. Read-only.
// Without a tenant: the system (version, uptime, disk, calls now, license) and one line per tenant.
// With a tenant: its accounts, registered phones, trunks and recent call quality.
import { rateCall, summarize } from "./quality-v1.js";

const rowsOf = (data) => Array.isArray(data) ? data : Array.isArray(data?.data) ? data.data : data && typeof data === "object" ? Object.values(data) : [];
const days = (seconds) => { const d = Math.floor(Number(seconds || 0) / 86400), h = Math.floor((Number(seconds || 0) % 86400) / 3600); return d ? `${d} d ${h} h` : `${h} h`; };
const trunkState = (trunks) => {
  const watched = rowsOf(trunks).filter((t) => String(t?.disabled ?? "") !== "true" && /^(register|options)$/i.test(String(t?.type ?? "")));
  const down = watched.filter((t) => !/^2\d\d\b/.test(String(t?.status1 ?? "").trim()));
  return { total: watched.length, up: watched.length - down.length, down: down.map((t) => String(t.name || t.id)) };
};
const safe = async (promise, fallback = null) => { try { return await promise; } catch { return fallback; } };

// Runs at most `limit` reads at a time.
async function pool(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) { const i = next++; out[i] = await fn(items[i], i); }
  }));
  return out;
}

async function tenantLine(readPbx, domain) {
  const [total, regs, trunks] = await Promise.all([
    safe(readPbx("get_rest_domain_domain_status_total", { pathParams: { domain } })),
    safe(readPbx("get_rest_domain_domain_status_registrations", { pathParams: { domain } })),
    safe(readPbx("get_rest_domain_domain_domain_trunks", { pathParams: { domain } })),
  ]);
  return { domain, accounts: total?.total ?? null, registered: regs?.registrations ?? null, trunks: trunks ? trunkState(trunks) : null };
}

export async function buildOverview({ readPbx, domains, trouble, domain = null, qualityCalls = 10 }) {
  const now = new Date().toISOString();
  const open = (trouble?.open || []).filter((issue) => !domain || issue.domain === domain);
  const attention = open.map((issue) => ({ level: "bad", text: `${issue.title} (${issue.domain})`, detail: issue.detail, ask: issue.kind === "quality" ? `Check call quality on ${issue.domain}` : issue.kind === "trunk" ? `Why is ${issue.account || "that trunk"} down?` : `Why did ${issue.account ? `extension ${issue.account}` : "those phones"} lose registration?` }));

  if (!domain) {
    const [status, license, names] = await Promise.all([
      safe(readPbx("get_rest_system_status", {})),
      safe(readPbx("get_rest_system_license", {})),
      safe(domains(), []),
    ]);
    const tenants = await pool(names.slice(0, 30), 4, (name) => tenantLine(readPbx, name));
    const disk = parseInt(String(status?.fsstat || ""), 10);
    if (Number.isFinite(disk) && disk >= 85) attention.push({ level: disk >= 95 ? "bad" : "warn", text: `Disk is ${disk}% full`, ask: "What is using the disk?" });
    if (license && license.licensed === false) attention.push({ level: "bad", text: "The PBX license is not active", ask: "Show the license" });
    for (const t of tenants) if (t.trunks?.down.length && !open.some((issue) => issue.kind === "trunk" && issue.domain === t.domain)) attention.push({ level: "warn", text: `${t.trunks.down.length} trunk${t.trunks.down.length === 1 ? "" : "s"} not registered on ${t.domain}: ${t.trunks.down.join(", ")}`, ask: `Show the trunks on ${t.domain}` });
    return {
      scope: "system", at: now,
      tiles: [
        { label: "PBX version", value: String(status?.version || "?").replace(/\s*\(.*\)$/, ""), note: status?.uptime ? `up ${days(status.uptime)}` : "" },
        { label: "Tenants", value: String(status?.domains ?? names.length), note: license?.domains ? `of ${license.domains.max} licensed` : "" },
        { label: "Accounts", value: String(status?.users ?? tenants.reduce((a, t) => a + (t.accounts || 0), 0)) },
        { label: "Phones registered", value: String(tenants.reduce((a, t) => a + (t.registered || 0), 0)) },
        { label: "Trunks", value: `${tenants.reduce((a, t) => a + (t.trunks?.up || 0), 0)} up`, note: `${tenants.reduce((a, t) => a + (t.trunks?.down.length || 0), 0)} not registered`, level: tenants.some((t) => t.trunks?.down.length) ? "warn" : "" },
        { label: "Calls now", value: String(status?.current_calls ?? "?") },
        { label: "Disk", value: status?.fsstat ? String(status.fsstat) : "?", level: Number.isFinite(disk) && disk >= 85 ? "warn" : "" },
        { label: "Trouble", value: String(open.length), note: open.length ? "open now" : trouble?.watching ? "all clear" : "watch off", level: open.length ? "bad" : "good" },
      ],
      tenants: tenants.map((t) => ({ domain: t.domain, accounts: t.accounts, registered: t.registered, trunksUp: t.trunks?.up ?? null, trunksDown: t.trunks?.down.length ?? null })),
      attention,
      suggestions: ["Anything wrong on the PBX?", "Show the phones on <tenant>", "Check call quality on <tenant>", "Create an extension on <tenant>"],
      lastWatchCheck: trouble?.lastCheck || null,
    };
  }

  const [line, cdrs] = await Promise.all([
    tenantLine(readPbx, domain),
    safe(readPbx("get_rest_domain_domain_cdrs_1", { pathParams: { domain }, queryParams: { page: 1, size: qualityCalls } })),
  ]);
  const rated = (await pool(rowsOf(cdrs).filter((r) => r && r.id !== undefined).slice(0, qualityCalls), 4, async (row) => safe(readPbx("get_rest_domain_domain_cdr", { pathParams: { domain }, queryParams: { id: row.id } }).then(rateCall)))).filter(Boolean);
  const quality = summarize(rated);
  if (line.trunks?.down.length && !open.some((issue) => issue.kind === "trunk")) attention.push({ level: "warn", text: `Trunk not registered: ${line.trunks.down.join(", ")}`, ask: `Show the trunks on ${domain}` });
  if (quality.bad) attention.push({ level: "warn", text: `${quality.bad} of the last ${quality.checked} calls sounded bad`, detail: quality.targets.slice(0, 3).map((t) => t.target).join(", "), ask: `Check call quality on ${domain}` });
  return {
    scope: "tenant", domain, at: now,
    tiles: [
      { label: "Accounts", value: String(line.accounts ?? "?") },
      { label: "Phones registered", value: String(line.registered ?? "?") },
      { label: "Trunks", value: line.trunks ? `${line.trunks.up} up` : "?", note: line.trunks?.down.length ? `${line.trunks.down.length} not registered` : "", level: line.trunks?.down.length ? "warn" : "" },
      { label: "Call quality", value: quality.averageMos !== null ? `MOS ${quality.averageMos}` : "no data", note: quality.checked ? `last ${quality.checked} calls, ${quality.bad} bad` : "", level: quality.bad ? "warn" : quality.checked ? "good" : "" },
      { label: "Trouble", value: String(open.length), note: open.length ? "open now" : trouble?.watching ? "all clear" : "watch off", level: open.length ? "bad" : "good" },
    ],
    attention,
    suggestions: [`Show the phones on ${domain}`, `Check call quality on ${domain}`, `List the queues on ${domain}`, `Create an extension on ${domain}`],
    lastWatchCheck: trouble?.lastCheck || null,
  };
}
