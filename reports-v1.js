// Report cards for the checks an operator runs most: what happened, what was found, and the next step.
// Each one turns what a read tool already returns into { title, tenant, headline, rows, outcome } for withReport.
// Nothing is read or worked out twice here, and nothing is added that the tool did not return. A row is
//   ok  fine      unchecked  look at this      bad  a problem
import { countryText, serversIn } from "./geo-v1.js";
import { threatText } from "./threat-v1.js";
import { minutesText } from "./outage-log-v1.js";
import { keyText } from "./phone-buttons-v1.js";

const MAX_ROWS = 40;
const cut = (value, max = 220) => { const text = String(value ?? "").replace(/\s+/g, " ").trim(); return text.length > max ? `${text.slice(0, max - 3)}...` : text; };
const plural = (count, one, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;
const dots = (...parts) => parts.flat().filter(Boolean).join(" \u00b7 ");
// Always in UTC and says so: the server does not know where the reader is.
export const when = (iso) => { const at = Date.parse(iso); return Number.isFinite(at) ? `${new Date(at).toLocaleString("en-US", { timeZone: "UTC", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hourCycle: "h23" })} UTC` : ""; };
// The card shows the first rows and says how many are left.
const limit = (rows, more = "Ask for a smaller range to see them.") => rows.length > MAX_ROWS ? [...rows.slice(0, MAX_ROWS), { label: `${rows.length - MAX_ROWS} more`, status: "unchecked", note: more }] : rows;
const next = (text) => ({ label: "Next step", status: "unchecked", note: cut(text, 400) });

export function outagesReport(domain, history) {
  const rows = history.items.map((item) => ({
    label: cut(item.name, 90), status: item.how === "open" ? "bad" : item.how === "unknown" ? "unchecked" : "ok",
    note: dots(domain ? "" : item.domain, `from ${when(item.start)}`, { open: `still down, ${minutesText(item.minutes || 1)} so far`, back: `back after ${minutesText(item.minutes || 1)}`, joined: "then part of a bigger outage", unknown: "end not seen: the server restarted" }[item.how]),
  }));
  // The same phone night after night is worth more than a list of short drops.
  const seen = new Map();
  for (const item of history.items) if (item.kind === "phone") seen.set(`${item.name} on ${item.domain}`, (seen.get(`${item.name} on ${item.domain}`) || 0) + 1);
  const often = [...seen].filter(([, count]) => count >= 3).sort((a, b) => b[1] - a[1])[0];
  const shown = limit(rows, "Ask for fewer days or one tenant to see them.");
  if (often) shown.unshift({ label: "Keeps dropping", status: "unchecked", note: `${cut(often[0], 120)}: ${often[1]} times` });
  return { title: "Outage history", tenant: domain || null, headline: history.summary, rows: shown.length ? shown : [{ label: "Phones and trunks", status: "ok", note: "Nothing went down" }], outcome: history.counts.openNow ? "failed" : often ? "unchecked" : "done" };
}

const from = (row) => dots(countryText(row), row.network);
const deviceRow = (row) => ({ label: `Extension ${row.user} on ${row.domain}`, status: "bad", note: dots(row.countryName, cut(row.ua, 80), `${row.ip} over ${row.transport}`, row.provisioned ? "provisioned by this PBX" : "NOT provisioned by this PBX") });
export function securityWatchReport(report) {
  const customers = report.addresses.filter((row) => row.knownAs), others = report.addresses.filter((row) => !row.knownAs), line = (row) => dots(from(row), `blocked ${plural(row.times, "time")}`, row.traffic.join(" and "), cut(row.reasons.join("; "), 90), threatText(row.threat), `last ${when(row.last)}`);
  const rows = [
    ...customers.map((row) => ({ label: `${row.ip} is one of yours`, status: "bad", note: dots(cut(row.knownAs, 160), line(row)) })),
    ...report.devicesAbroad.map(deviceRow),
    ...report.signIns.map((row) => ({ label: `Sign-in: ${cut(row.account, 60)}`, status: row.own ? "unchecked" : "bad", note: dots(row.why, row.own && "from an address your phones or access list use", row.ip, from(row), when(row.at)) })),
    ...others.map((row) => ({ label: row.ip, status: "unchecked", note: line(row) })),
  ];
  const notes = [
    ...(report.byCountry.length ? [{ label: "Where from", status: "ok", note: report.byCountry.slice(0, 6).map((row) => `${row.name} ${row.count}`).join(", ") }] : []),
    ...(report.connections.addresses.length ? [{ label: "Most connections", status: "ok", note: cut(report.connections.addresses.slice(0, 5).map((row) => `${row.ip} ${row.connections} (${countryText(row)}${row.knownAs ? ", yours" : row.threat?.level ? `, threat ${row.threat.level}` : ""})`).join(", "), 400) }] : []),
    { label: "Blocked right now", status: "ok", note: report.blockedNow.length ? cut(report.blockedNow.map((row) => `${row.ip} (${row.secondsLeft} s left)`).join(", "), 300) : "Nobody" },
    ...(report.watch.lastError ? [{ label: "The PBX could not be read", status: "bad", note: cut(report.watch.lastError) }] : []),
    ...(report.threatCheck?.problem ? [{ label: "Threat check", status: "unchecked", note: cut(report.threatCheck.problem) }] : []),
    ...(!report.location.ready ? [{ label: "Location", status: "unchecked", note: cut(report.location.error || "The location files are still being downloaded.") }] : []),
  ];
  return { title: "PBX security", headline: report.summary, rows: [...notes, ...limit(rows, "Ask for fewer hours to see them.")], outcome: customers.length || report.devicesAbroad.length || report.totals.signIns ? "failed" : report.totals.blocks ? "unchecked" : "done" };
}
export function securityAddressReport(at) {
  const now = at.blockedNow[0], rows = [
    { label: "Where", status: at.country || at.private ? "ok" : "unchecked", note: from(at) || "Unknown" },
    ...(at.threat ? [
      { label: "Threat check", status: { low: "ok", medium: "unchecked", high: "bad" }[at.threat.level] || "unchecked", note: at.threat.level ? cut(threatText({ ...at.threat, owner: "" }), 400) : "Not on the free lists. A free AbuseIPDB key on the Security page adds other people's reports" },
      ...(at.threat.lastReported ? [{ label: "Last reported", status: "ok", note: dots(when(at.threat.lastReported), at.threat.score !== null && `AbuseIPDB score ${at.threat.score} of 100`) }] : []),
      ...(at.threat.owner || at.threat.abuseContact ? [{ label: "Registered to", status: "ok", note: dots(at.threat.owner, at.threat.range, at.threat.abuseContact && `complaints to ${at.threat.abuseContact}`) }] : []),
      ...(at.threat.hostname || at.threat.usage ? [{ label: "What it is", status: "ok", note: dots(at.threat.usage, at.threat.hostname) }] : []),
      ...(serversIn(at) ? [{ label: "Two countries", status: "unchecked", note: `The network is registered in ${at.countryName}, but AbuseIPDB places the servers in ${at.threat.country}. Who rents them can be anywhere` }] : []),
      { label: "Asked", status: "ok", note: dots(at.threat.sources.join(", "), when(at.threat.checkedAt)) },
    ] : []),
    { label: "Used on this PBX by", status: "ok", note: at.knownAs ? cut(at.knownAs, 300) : "Nobody that is signed in now" },
    ...at.devices.map((row) => ({ label: `Extension ${row.user} on ${row.domain}`, status: "ok", note: dots(cut(row.ua, 80), row.transport, row.kind, row.provisioned ? "provisioned by this PBX" : "not provisioned by this PBX") })),
    { label: "Blocked now", status: now ? "bad" : "ok", note: now ? `${now.traffic}: ${now.reason}, ${now.secondsLeft} seconds left` : "No" },
    ...(at.connections ? [{ label: "Connections", status: "ok", note: dots(`${at.connections.connections} in the PBX's record`, `at most ${at.connections.busiest} at a time`, at.connections.last && `last ${at.connections.last} PBX time`) }] : []),
    ...(at.blocks ? [{ label: "Blocked before", status: "unchecked", note: dots(plural(at.blocks.times, "time"), at.blocks.reasons.join("; "), `first ${when(at.blocks.first)}`, `last ${when(at.blocks.last)}`) }] : []),
    ...at.setByHand.map((row) => ({ label: row.allow ? "Allowed by hand" : "Blocked by hand", status: "ok", note: dots(`${row.ip}/${Math.min(row.mask, 128)}`, cut(row.comment)) })),
  ];
  const headline = now && at.knownAs ? "The PBX is blocking an address that a customer uses." : now ? "The PBX is blocking it now." : at.blocks ? `Blocked ${plural(at.blocks.times, "time")} before, not now.` : at.knownAs ? "In use on this PBX, and not blocked." : at.connections ? `Connected ${plural(at.connections.connections, "time")} in the last day and was never blocked. Nobody signed in to this PBX uses it.` : "Not seen on this PBX.";
  return { title: `Address ${at.ip}`, headline, rows, outcome: (now && at.knownAs) || (!at.knownAs && at.threat?.level === "high") ? "failed" : now || at.blocks || (at.connections && !at.knownAs) ? "unchecked" : "done" };
}

// The reminders, as a card.
export function remindersReport(view) {
  const line = (item) => dots(item.state === "due" ? `was due ${when(item.due)}` : `${when(item.due)}`, item.everyHours && `repeats every ${item.everyHours} h`, item.untilOk && "until it is solved", item.last?.text, item.note && cut(item.note, 120), `set by ${item.by}`);
  const rows = view.open.map((item) => ({ label: cut(item.title, 90), status: item.state === "due" ? "bad" : item.last?.ok === false ? "unchecked" : "ok", note: line(item) }));
  const headline = !view.open.length ? "No open reminders." : `${plural(view.open.length, "open reminder")}.${view.due ? ` ${view.due} waiting for you.` : ""}`;
  return { title: "Reminders", rows: rows.length ? rows : [{ label: "Nothing to follow", status: "ok", note: "Ask to be reminded of anything you are working on" }], headline, outcome: view.due ? "failed" : "done" };
}
export function briefingReport(b) {
  const rows = [...b.needs.map((item) => ({ label: cut(item.title, 110), status: "bad", note: dots(item.text, item.domain) })), ...b.happened.map((item) => ({ label: cut(item.title, 110), status: item.routine ? "ok" : "unchecked", note: dots(item.text, item.domain) })), ...b.ahead.map((item) => ({ label: `Coming up: ${cut(item.title, 90)}`, status: "ok", note: when(item.at) })), ...b.missing.map((name) => ({ label: "Not checked", status: "unchecked", note: `Could not read ${name}` }))];
  return { title: "Briefing", headline: b.headline, outcome: b.needs.length ? "failed" : "done", rows: rows.length ? rows : [{ label: `Last ${b.hours} hours`, status: "ok", note: "Nothing went down" }] };
}
export function watchListReport(list) {
  const phone = (row) => `${row.extension}${row.domain === "*" ? " on every tenant" : ` on ${row.domain}`}${row.wait !== undefined ? ` after ${row.wait} min` : ""}`;
  const names = (rows) => cut(`${rows.slice(0, 12).map(phone).join(", ")}${rows.length > 12 ? ` and ${rows.length - 12} more` : ""}`, 500);
  return { title: "Watch list", headline: list.phones === "listed" ? `Only ${plural(list.listed.length, "phone")} on the list raise an alert.` : "Every phone that goes missing raises an alert.", outcome: "done", rows: [
    { label: "Wait before an alert", status: "ok", note: list.wait ? plural(list.wait, "minute") : list.speed === "fast" ? "About 10 to 40 seconds (fast)" : "About 2 minutes" },
    { label: "Alerts go to", status: "ok", note: { phone: "Phone app", email: "Email", both: "Phone app and email" }[list.sendTo || "phone"] },
    { label: "Quiet time", status: "ok", note: list.quiet ? `${list.quiet.from} to ${list.quiet.to} every day (${list.quiet.zone})` : "None" },
    ...(list.listed.length ? [{ label: "Must stay up", status: "ok", note: names(list.listed) }] : []),
    ...(list.ignored.length ? [{ label: "Never alerted", status: "ok", note: names(list.ignored) }] : []),
    { label: "To change it", status: "ok", note: "Setup page, under Watch list" },
  ] };
}

// Newest lines first: on a card the end of the log is what matters. The whole answer stays in the tool's data.
export function pbxLogReport(domain, data) {
  const lines = [...data.lines].reverse().slice(0, 25);
  const rows = lines.map((line) => ({ label: dots(line.time, line.kind) || "Line", status: "ok", note: cut(line.text, 260) }));
  if (data.lines.length > lines.length) rows.push({ label: `${data.lines.length - lines.length} older lines`, status: "unchecked", note: "Ask for certain words, or fewer minutes." });
  return { title: "PBX log", tenant: domain || null, headline: data.lines.length ? `${plural(data.lines.length, "log line")} found, newest first.` : "No log lines found.", outcome: data.lines.length && !data.notes.length ? "done" : "unchecked", rows: [...data.notes.map((note) => ({ label: "Note", status: "unchecked", note: cut(note, 400) })), ...rows] };
}

const certStatus = { ok: "ok", warn: "unchecked", fail: "bad" };
const certRank = { fail: 0, warn: 1, ok: 2 };
export function certificatesReport(domain, data) {
  const rows = [...data.checks].sort((a, b) => certRank[a.status] - certRank[b.status]).map((check) => {
    const expires = check.cert?.validTo ? `valid until ${String(check.cert.validTo).slice(0, 10)}${Number.isFinite(check.cert.daysLeft) ? ` (${plural(check.cert.daysLeft, "day")})` : ""}` : "";
    return { label: check.host, status: certStatus[check.status] || "unchecked", note: cut(dots(check.problems, check.warnings, expires, check.status === "ok" ? check.unverified : "") || "Good", 400) };
  });
  const bad = data.checks.filter((c) => c.status === "fail").length, warn = data.checks.filter((c) => c.status === "warn").length;
  return { title: "Certificates", tenant: domain || null, headline: data.summary, outcome: bad ? "failed" : warn ? "unchecked" : "done", rows: [
    ...limit(rows, "Ask for one tenant to see it."),
    ...(data.leftovers.length ? [{ label: "Left over", status: "unchecked", note: `${plural(data.leftovers.length, "certificate")} from tenants that no longer exist` }] : []),
    ...data.notes.map((note) => ({ label: "Note", status: "unchecked", note: cut(note, 300) })),
  ] };
}
const rank = { fail: 0, warn: 1, skipped: 2, ok: 3 };
export function certificateUploadReport(domain, result) {
  const cert = result.certificate;
  return { title: "Certificate check before import", tenant: domain || null, headline: result.status === "fail" ? "Do not import this certificate as it is." : result.status === "warn" ? "It can be imported, with warnings." : "It is good to import.", outcome: result.status === "fail" ? "failed" : result.status === "warn" ? "unchecked" : "done", rows: [
    ...[...(result.checks || result.problems.map((note) => ({ label: "Problem", status: "fail", note })))].sort((a, b) => rank[a.status] - rank[b.status]).map((c) => ({ label: c.label, status: { ok: "ok", fail: "bad" }[c.status] || "unchecked", note: cut(c.note, 400) })),
    ...(cert ? [{ label: "Names", status: "ok", note: cut(cert.names.join(", "), 300) }, { label: "Issued by", status: "ok", note: cut(cert.issuer) }, { label: "Valid until", status: "ok", note: `${String(cert.validTo).slice(0, 10)} (${plural(cert.daysLeft, "day")})` }] : []),
  ] };
}

const alertStatus = { sent: "ok", partly: "unchecked", skipped: "unchecked", failed: "bad", no_phone: "bad" };
const outsideRow = (o) => ({ label: "Outside check", status: !o.on ? "unchecked" : o.held || o.problem ? "bad" : o.pausedUntil ? "unchecked" : "ok",
  note: !o.on ? "Off. Nobody tells you when this server itself goes down. Turn it on on the setup page, under Alerts" : o.held ? `No sign of life is sent, because ${o.held}` : o.problem ? `Not getting through: ${o.problem}` : o.pausedUntil ? `Being tested: quiet until ${when(o.pausedUntil)}` : dots(o.service, o.lastOk ? `last sign of life ${when(o.lastOk)}` : "waiting for the first one") });
export function alertsReport(domain, { alerts, chain, notes }) {
  const watch = chain.watch || {}, broken = watch.watching === false || Boolean(watch.lastError);
  const rows = [
    { label: "Watch", status: watch.watching === undefined ? "unchecked" : broken ? "bad" : "ok", note: watch.watching === undefined ? "The setup page is not running here" : dots(watch.watching ? "Running" : "Stopped", watch.lastCheck ? `last look ${when(watch.lastCheck)}` : "no look yet") },
    ...(chain.outsideCheck ? [outsideRow(chain.outsideCheck)] : []),
    ...notes.map((note) => ({ label: "Note", status: "unchecked", note: cut(note, 300) })),
    ...alerts.items.map((item) => ({ label: item.test ? "Test alert" : cut(item.event?.title || "Alert", 90), status: alertStatus[item.outcome] || "unchecked", note: dots(when(item.at), item.event?.domain, item.channel === "email" ? "email" : "phone app", { sent: "delivered", partly: `reached ${item.sent} of ${plural(item.devices, "phone")}`, skipped: "skipped", failed: "not delivered", no_phone: "no phone to send to" }[item.outcome], cut(item.reason, 160)) })),
  ];
  return { title: "Watch alerts", tenant: domain || null, headline: alerts.summary.replace(/ See the failed ones below\.$/, ""), rows: limit(rows), outcome: broken || alerts.counts.failed || alerts.counts.no_phone ? "failed" : notes.length || alerts.counts.partly || watch.watching === undefined ? "unchecked" : "done" };
}

const STEPS = { change_planned: "Planned", change_approval_requested: "Approval asked", change_approved: "Approved", change_approval_used: "Approval used", change_denied: "Denied", change_done_without_asking: "Allowed without asking" };
export function changeHistoryReport(data) {
  if (!data.found) return { title: "Change history", headline: "No change with that ID was found on this server.", outcome: "unchecked", rows: [{ label: "Change ID", status: "unchecked", note: cut(data.changeId) }, next("Check the ID, and that the AI app is connected to the server that made the change.")] };
  const a = data.approval;
  const headline = data.applied ? `Applied ${when(data.applied.at)}.` : a?.denied ? "Denied. Nothing was changed." : a?.waiting ? "Waiting for approval. Nothing has changed yet." : "Not applied. Nothing was changed.";
  const steps = data.events.map((event) => ({ label: STEPS[event.step] || cut(String(event.step).replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase()), 80), status: event.step === "change_denied" ? "bad" : "ok", note: when(event.at) }));
  const who = a?.approvedBy ? [{ label: "Approved by", status: "ok", note: cut(a.approvedBy) }] : a && a.asked === false ? [{ label: "Approval", status: "ok", note: "Not asked: the setup page allows this kind of change" }] : [];
  return { title: "Change history", headline, outcome: data.applied ? "done" : a?.denied ? "failed" : "unchecked", rows: limit([{ label: "Change ID", status: "ok", note: cut(data.changeId) }, ...who, ...steps]) };
}

const routeRows = (route) => [
  ...route.problems.map((problem) => ({ label: problem.fixLabel || "Problem", status: "bad", note: cut(problem.text, 400) })),
  ...(route.trunk ? [{ label: "OpenAI trunk", status: route.problems.some((p) => p.code === "trunk-off") ? "bad" : "ok", note: cut(route.trunk.name) }] : []),
  ...(route.dialPlan ? [{ label: "Dial plan", status: route.problems.some((p) => ["not-assigned", "no-rule", "rule-off", "rule-order"].includes(p.code)) ? "bad" : "ok", note: cut(route.dialPlan.name) }] : []),
];
export function routeReport(domain, agent, route) {
  const rows = routeRows(route);
  return { title: agent ? `Voice agent ${agent}: way to OpenAI` : "Voice agents: way to OpenAI", tenant: domain, outcome: route.status === "ok" ? "done" : route.status === "problem" ? "failed" : "unchecked",
    headline: route.status === "ok" ? "Ready. Calls reach OpenAI." : route.status === "problem" ? `Calls do not reach OpenAI yet: ${plural(route.problems.length, "thing")} to fix.` : "Could not be checked.",
    rows: rows.length ? rows : [{ label: "Way to OpenAI", status: "unchecked", note: cut(route.summary, 400) }] };
}

const PROVIDERS = { openai: "OpenAI", gemini: "Gemini", grok: "Grok", elevenlabs: "ElevenLabs" };
export function voiceAgentReport(domain, agent, data) {
  const ai = data.ai || {}, route = data.openaiRoute, warnings = data.warnings || [];
  if (!data.hasScript) return { title: `Voice agent ${agent}`, tenant: domain, headline: data.note || "It has no script.", outcome: "unchecked", rows: [{ label: "Script", status: "unchecked", note: "None" }] };
  const field = (label, value, max) => value === undefined || value === null || value === "" ? [] : [{ label, status: "ok", note: cut(value, max) }];
  const rows = [
    ...(route ? routeRows(route).filter((row) => row.status === "bad") : []),
    ...warnings.map((text) => ({ label: "Warning", status: "unchecked", note: cut(text, 400) })),
    ...field("AI", dots(PROVIDERS[ai.provider] || ai.provider, ai.model)), ...field("Voice", ai.voice), ...field("Company", ai.company), ...field("Greeting", ai.greeting, 260),
    ...field("Transfers", Array.isArray(ai.transfers) ? ai.transfers.map((row) => `${row.name}: ${row.number}`).join(", ") : "", 400),
    ...field("Appointments", ai.schedule?.name ? `Books in ${ai.schedule.name}'s calendar` : ""),
    ...field("If the AI does not answer", ai.fallback ? `Goes to ${ai.fallback}${ai.fallbackSeconds ? ` after ${ai.fallbackSeconds} seconds` : ""}` : ""),
    ...field("Script", data.madeByBuilder ? "Made with the voice agent builder" : "Written by hand"),
    ...(route && route.status === "ok" ? [{ label: "Way to OpenAI", status: "ok", note: "Ready" }] : []),
  ];
  const broken = route?.status === "problem";
  return { title: `Voice agent ${agent}`, tenant: domain, rows, outcome: broken ? "failed" : warnings.length || route?.status === "unknown" ? "unchecked" : "done", headline: broken ? "This agent cannot reach OpenAI yet." : warnings.length ? "Set up, with something to look at." : route?.status === "ok" ? "Set up and able to reach OpenAI." : "This is how the agent is set up." };
}

export function findExtensionReport(extension, data, tenantsChecked) {
  const rows = data.matches.flatMap(({ domain, records }) => records.map((row) => {
    const name = [row.first_name, row.display_name].filter(Boolean).join(" "), regs = Number(row.regs);
    return { label: `${row.name || extension || "Extension"} on ${domain}`, status: "ok", note: dots(cut(name, 80), Number.isFinite(regs) && row.regs !== "" ? (regs ? `${plural(regs, "phone")} registered` : "no phone registered") : "", String(row.dnd) === "true" ? "do not disturb is on" : "") };
  }));
  const failed = data.errors.map((row) => ({ label: row.domain, status: "bad", note: `Could not be searched: ${cut(row.error, 160)}` }));
  const what = extension ? `Extension ${extension}` : "Extensions";
  return { title: "Find an extension", headline: rows.length ? `${what} found on ${data.matches.length} of ${plural(tenantsChecked, "tenant")}.` : `${what} not found on ${plural(tenantsChecked, "tenant")}.`, outcome: failed.length || !rows.length ? "unchecked" : "done", rows: [...failed, ...limit(rows, "Give an extension number to see fewer.")] };
}

// devices: as read by phone-buttons-v1.js, with the keys that are set.
export function buttonsReport(account, devices) {
  const at = account.lastIndexOf("@"), extension = at > 0 ? account.slice(0, at) : account, domain = at > 0 ? account.slice(at + 1) : null;
  const rows = devices.flatMap((device) => [
    { label: [device.vendor, device.model].filter(Boolean).join(" ") || "Phone", status: !device.readable ? "bad" : device.registered ? "ok" : "unchecked", note: dots(device.address, device.registered ? "registered now" : "not registered", !device.readable ? cut(device.error, 160) : device.keys.length ? `${plural(device.keys.length, "button")} set` : "no buttons set") },
    ...device.keys.map((key) => ({ label: `${key.name} ${key.sort}`.trim(), status: "ok", note: cut(keyText(key), 160) })),
  ]);
  return { title: `Buttons of extension ${extension}`, tenant: domain, headline: devices.length ? `${plural(devices.length, "phone")}, ${plural(devices.reduce((sum, device) => sum + device.keys.length, 0), "button")} set.` : "No phone is set up for this extension.", rows: limit(rows, "Name one phone to see its buttons."), outcome: !devices.length || devices.some((d) => !d.registered) ? "unchecked" : "done", ...(devices.some((d) => !d.readable) ? { outcome: "failed" } : {}) };
}
