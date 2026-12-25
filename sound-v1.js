// Where does bad sound come from? Compares one phone's calls with the other phones at the same location, with
// phones elsewhere and with the carrier lines. Whatever the bad calls share is where to look.
// The PBX measures every call side itself (what arrived from the phone), and many phones report what they heard.
import { nameOfSide, parseQuality, rateLeg, sidesOf, SHORTEST } from "./quality-v1.js";

const PRIVATE = /^(?:10\.|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/;
const MIN_CALLS = 3, OFTEN = 0.2, FINE = 0.1, READ_AT_ONCE = 5;
const hostOf = (address) => (/^(?:\w+:)?\[?([0-9a-f.:]+?)\]?(?::\d+)?$/i.exec(String(address || "").trim()) || [])[1] || "";
// Phones behind one public address are one location. Inside a private network, one address block is.
export const siteOf = (address) => { const ip = hostOf(address); return PRIVATE.test(ip) ? ip.replace(/\.\d+$/, ".x") : ip; };

// Where a phone is: the address its sound came from. When the PBX calls a phone, its record holds the phone's own private
// address, and offices everywhere use the same private addresses. So a public address wins, wherever it is found.
function placeOf(leg, report, registered) {
  const seen = [(/RemoteAddr:IP=(\S+)/.exec(report.split("RemoteMetrics:")[0]) || [])[1], leg.ipadr, registered].map(hostOf).filter(Boolean);
  return siteOf(seen.find((ip) => !PRIVATE.test(ip)) || seen[0]);
}

// addresses: extension -> the address it is registered from, for calls that do not show one.
export function soundLegs(record, id = record?.id, addresses = new Map()) {
  const start = Number(record?.start) || 0, held = (record?.states || []).reduce((all, state) => all + (Number(state.durationhold) || 0) / 1000, 0);
  return sidesOf(record).flatMap(([leg, trunk]) => {
    const report = String(leg.quality || ""), quality = parseQuality(report), rating = rateLeg(quality);
    const talked = leg.connect && leg.end ? Number(leg.end) - Number(leg.connect) : 0, packets = /PACKETS=(\d+)/.exec(report.split("RemoteMetrics:")[0]);
    if (talked < SHORTEST) return [];
    // An answered side of 10 seconds or more that sent next to nothing: the PBX did not hear it at all.
    // A phone that puts the call on hold stops sending, so that time does not count.
    const open = talked - held, silent = Boolean(packets) && open >= 10 && Number(packets[1]) < open;
    if (!rating && !silent) return [];
    const name = nameOfSide(leg, trunk);
    if (!name) return [];
    // Without a score or a loss count, fine jitter alone does not show that a direction was fine.
    const side = (part) => { const bad = part ? rateLeg({ local: part }).bad : null; return bad || (part && (part.mos !== null || part.lossPct !== null)) ? bad : null; };
    return [{ call: id, at: start, trunk, name, person: String(leg["extension-name"] || "").slice(0, 60), device: String(leg.ua || "").slice(0, 60), site: trunk ? "" : placeOf(leg, report, addresses.get(name)), talked,
      mos: rating?.mos ?? null, lossPct: rating?.lossPct ?? null, jitterMs: rating?.jitterMs ?? null, rttMs: rating?.rttMs ?? null,
      bad: silent || rating?.bad === true, silent, why: silent ? ["no sound arrived from it"] : rating?.why || [], sentBad: silent || side(quality?.local), heardBad: side(quality?.remote) }];
  });
}

const middle = (list) => { const known = list.filter((v) => typeof v === "number").sort((a, b) => a - b); return known.length ? Math.round(known[Math.floor((known.length - 1) / 2)] * 10) / 10 : null; };
function sum(legs) {
  const calls = legs.length, bad = legs.filter((leg) => leg.bad).length, scores = legs.map((leg) => leg.mos).filter((mos) => mos > 0);
  return { calls, bad, phones: new Set(legs.map((leg) => leg.name)).size, mos: scores.length ? Math.round((scores.reduce((a, b) => a + b, 0) / scores.length) * 100) / 100 : null,
    lossPct: middle(legs.map((leg) => leg.lossPct)), jitterMs: middle(legs.map((leg) => leg.jitterMs)), rttMs: middle(legs.map((leg) => leg.rttMs)),
    state: bad >= 2 && bad / calls >= OFTEN ? "bad" : calls >= MIN_CALLS && bad / calls < FINE ? "fine" : "unclear" };
}
const of = (row) => `${row.bad} of ${row.calls}`;
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

// What is wrong with the sound, from the bad calls: the most common reason, and which way the sound went.
function kindOf(legs) {
  const bad = legs.filter((leg) => leg.bad), has = (word) => bad.filter((leg) => leg.why.some((why) => why.includes(word))).length;
  const counts = [["silent", has("no sound")], ["loss", has("packet loss")], ["jitter", has("jitter")], ["delay", has("delay")]].sort((a, b) => b[1] - a[1]);
  const heard = bad.filter((leg) => leg.heardBad !== null), sent = bad.filter((leg) => leg.sentBad).length, got = heard.filter((leg) => leg.heardBad).length;
  return { kind: counts[0][1] ? counts[0][0] : "score", way: heard.length < 2 || heard.length < bad.length / 2 ? null : sent && !got ? "out" : got && !sent ? (bad.some((leg) => leg.sentBad === null) ? null : "in") : "both" };
}
const KIND = { silent: "no sound arrives at all", loss: "parts of the sound get lost", jitter: "the sound arrives unevenly (jitter)", delay: "the sound arrives late", score: "the score is low" };
const WAY = { out: "Only the sound coming from the phone is damaged. What it hears is fine.", in: "Only the sound going to the phone is damaged. What it sends is fine.", both: "The sound is damaged in both directions." };

const CAPTURE = "Record the network traffic (PCAP) of the next bad call. It is taken at the PBX, so it shows whether the sound was already damaged when it arrived there.";
const STEPS = {
  phone: (who) => [`Plug ${who} into the cable and socket of a phone nearby that works well, then make a test call.`, "If the bad sound moves with the phone, it is the phone: update its firmware, try another handset or headset, then replace it.", "If the bad sound stays at the old place, it is that cable, switch port or Wi-Fi."],
  "customer network": () => ["On a computer with a cable at that location, run two pings at the same time during a bad call: one to the router, one to the PBX.", "Loss or jumps to the router: the problem is inside the building (Wi-Fi, switch, cable or router).", "The router is clean but the PBX is not: it is the internet line. Send the provider both results with the times.", "Large uploads or backups can fill the line. Stop them for one test call, and give voice priority on the router."],
  pbx: () => ["Look at the PBX\u2019s processor load and network at the times of the bad calls.", "Check whether a backup, an update or another virtual machine on the same host ran then.", "Test the PBX\u2019s own internet line: phones at several locations share it."],
  carrier: () => ["Send the carrier the calls below with their times and numbers, and ask for the quality on their side.", "Make the same call through another trunk, if there is one. If it sounds good, it is this carrier.", "Record the traffic on the trunk during the next bad call."],
  unknown: () => ["Make a test call of at least 30 seconds that shows the problem, then check again."],
};

// legs: every rated call side of one tenant. phone: the extension people complain about.
export function compareSound({ legs, phone }) {
  const mine = legs.filter((leg) => !leg.trunk && leg.name === phone), sites = new Set(mine.map((leg) => leg.site).filter(Boolean)), others = legs.filter((leg) => !leg.trunk && leg.name !== phone);
  const myCalls = new Set(mine.map((leg) => leg.call)), newest = [...mine].sort((a, b) => b.at - a.at)[0], who = `phone ${phone}`, Who = `Phone ${phone}`;
  const groups = { phone: sum(mine), site: sum(others.filter((leg) => sites.has(leg.site))), elsewhere: sum(others.filter((leg) => leg.site && !sites.has(leg.site))), carrier: sum(legs.filter((leg) => leg.trunk)) };
  const { phone: me, site, elsewhere, carrier } = groups, trunkLegs = legs.filter((leg) => leg.trunk && myCalls.has(leg.call)), myTrunks = sum(trunkLegs);
  let where = "unknown", sure = "none", headline, because = [], shown = mine;
  if (me.state === "bad") {
    const { kind, way } = kindOf(mine);
    because.push(`${Who}: ${of(me)} calls sounded bad. Most often ${KIND[kind]}.`);
    if (site.calls) because.push(`${plural(site.phones, "other phone")} at the same location: ${of(site)} calls sounded bad.`);
    if (elsewhere.calls) because.push(`Phones at other locations: ${of(elsewhere)} calls sounded bad.`);
    if (carrier.calls) because.push(`Carrier lines: ${of(carrier)} calls sounded bad.`);
    if (way) because.push(WAY[way]);
    const upload = way === "out" ? "upload" : way === "in" ? "download" : "";
    if (elsewhere.state === "bad" && site.state !== "fine") { where = "pbx"; sure = carrier.state === "bad" ? "high" : "medium"; headline = "Phones at different locations sound bad, so look at the PBX or its own internet line."; }
    else if (site.state === "bad") { where = "customer network"; sure = elsewhere.state === "fine" || carrier.state === "fine" ? "high" : "medium"; headline = "Several phones at this location sound bad, so it is the customer\u2019s network or internet line."; if (upload) because.push(`On that network, look at the ${upload} first.`); }
    else if (site.state === "fine") { where = "phone"; sure = me.calls >= 5 && site.calls >= 5 ? "high" : "medium"; headline = `Only ${who} sounds bad. The other phones at the same location are fine, so it is this phone, its cable or its Wi-Fi.`; }
    else { where = "customer network"; sure = elsewhere.state === "fine" || carrier.state === "fine" ? "medium" : "low"; headline = `The problem is on the customer\u2019s side: ${who} itself, its network or the internet line. No other phone there made enough calls to say which.`; }
  } else if (myTrunks.state === "bad") {
    where = "carrier"; sure = myTrunks.calls >= 5 && me.state === "fine" ? "high" : "medium"; shown = trunkLegs;
    headline = `The carrier\u2019s side sounds bad, not ${who}.`;
    because = [`${Who}: ${of(me)} calls sounded bad on the phone\u2019s side.`, `The carrier\u2019s side of those calls: ${of(myTrunks)} sounded bad (${[...new Set(trunkLegs.filter((leg) => leg.bad).map((leg) => leg.name))].slice(0, 3).join(", ")}).`];
  } else if (me.calls < MIN_CALLS) headline = me.calls ? `Only ${plural(me.calls, "call")} of ${who} could be checked. That is too few to say where the problem is.` : `No recent call of ${who} lasted ${SHORTEST} seconds or more with a quality report, so its sound can\u2019t be compared.`;
  else { headline = me.bad ? `${of(me)} calls of ${who} sounded bad. That is too few to point at one place.` : `The last ${me.calls} checked calls of ${who} sounded fine.`; }
  const worst = shown.filter((leg) => leg.bad).sort((a, b) => b.at - a.at).slice(0, 8).map((leg) => ({ call: leg.call, at: leg.at, why: leg.why.join(", "), side: leg.trunk ? leg.name : leg.name }));
  const times = legs.map((leg) => leg.at).filter(Boolean);
  return { phone, person: newest?.person || "", device: newest?.device || "", site: [...sites][0] || "", where, sure, headline, because, groups, calls: worst,
    steps: [...STEPS[where](who), ...(where === "carrier" ? [] : [CAPTURE])], from: times.length ? Math.min(...times) : null, to: times.length ? Math.max(...times) : null };
}

// Every phone of a tenant that made calls, the worst first, and what the worst one points at.
export function soundOfTenant(legs) {
  const by = new Map();
  for (const leg of legs) { const key = `${leg.trunk ? "t" : "e"}${leg.name}`; by.set(key, [...(by.get(key) || []), leg]); }
  const rows = [...by.values()].map((list) => { const last = list.reduce((a, b) => (b.at > a.at ? b : a)); return { name: last.name, trunk: last.trunk, person: last.person, device: last.device, site: last.site, ...sum(list) }; })
    .sort((a, b) => (b.state === "bad") - (a.state === "bad") || b.bad / b.calls - a.bad / a.calls || b.calls - a.calls);
  const phones = rows.filter((row) => !row.trunk), trunks = rows.filter((row) => row.trunk), bad = phones.filter((row) => row.state === "bad"), line = trunks.find((row) => row.state === "bad");
  const checked = new Set(legs.map((leg) => leg.call)).size, badCalls = new Set(legs.filter((leg) => leg.bad).map((leg) => leg.call)).size;
  const worst = bad.length ? compareSound({ legs, phone: bad[0].name }) : null;
  let where = worst?.where || "unknown", sure = worst?.sure || "none", headline;
  if (worst) headline = worst.headline;
  else if (line) { where = "carrier"; sure = line.calls >= 5 && phones.some((row) => row.state === "fine") ? "high" : "medium"; headline = `The carrier line ${line.name} sounds bad: ${of(line)} calls. The phones themselves do not stand out.`; }
  else headline = !checked ? `None of the latest calls lasted ${SHORTEST} seconds or more with a quality report.` : badCalls ? `${badCalls} of ${checked} calls sounded bad, but no phone or line stands out.` : `All ${checked} checked calls sounded fine.`;
  return { where, sure, headline, checked, badCalls, phones, trunks, worst, steps: worst ? worst.steps : line ? STEPS.carrier() : [] };
}

// What to tell the customer: only what was measured, and what it does not prove.
export function customerNote({ domain, result }) {
  if (result.where === "unknown") return "";
  const day = (s) => new Date(s * 1000).toISOString().slice(0, 16).replace("T", " ") + " UTC";
  return [`We compared the calls on ${domain} from ${day(result.from)} to ${day(result.to)}.`, "", result.headline, "", "What we measured:", ...result.because.map((line) => `- ${line}`),
    ...(result.calls.length ? ["", "Calls that sounded bad:", ...result.calls.map((one) => `- ${day(one.at)}, call ${one.call}: ${one.why}`)] : []), "", "What to do next:", ...result.steps.map((line, i) => `${i + 1}. ${line}`),
    "", `How sure this is: ${result.sure}. The measurements are the phone system\u2019s own. They show where the damage happens, not yet the exact cause.`].join("\n");
}

// Reads the calls to compare: the phone's own first, then phones at the same location, then the rest.
// read(operationId, { pathParams, queryParams }) returns the PBX's answer.
export async function readSound({ domain, phone = "", read, rows, registrations = [], known = new Map(), own = 20, more = 40 }) {
  const list = (rows || (await read("get_rest_domain_domain_cdrs_1", { pathParams: { domain }, queryParams: { page: 1, size: 200 } })) || []).filter((row) => row && row.id !== undefined && Number(row.connect) > 0 && !(Number(row.end) - Number(row.connect) < SHORTEST));
  const has = (row, names) => (row.extensions || []).some((name) => names.has(String(name)));
  const addresses = new Map((Array.isArray(registrations) ? registrations : []).filter((row) => row?.user && !row.event).map((row) => [String(row.user), row.adr])), seen = new Map([...addresses].map(([name, adr]) => [name, siteOf(adr)]));
  const site = phone && seen.get(phone), near = new Set(site ? [...seen].filter(([name, at]) => name !== phone && at === site).map(([name]) => name) : []);
  const first = phone ? list.filter((row) => has(row, new Set([phone]))).slice(0, own) : [], rest = list.filter((row) => !first.includes(row) && !(phone && has(row, new Set([phone]))));
  const beside = rest.filter((row) => has(row, near)).slice(0, more / 2), wanted = [...first, ...beside, ...rest.filter((row) => !beside.includes(row)).slice(0, more - beside.length)];
  const legs = []; let failed = 0, next = 0;
  await Promise.all(Array.from({ length: READ_AT_ONCE }, async () => {
    while (next < wanted.length) {
      const { id } = wanted[next++];
      try { const data = known.get(String(id)) || (await read("get_rest_domain_domain_cdr", { pathParams: { domain }, queryParams: { id } })); legs.push(...soundLegs(Array.isArray(data) ? data[0] : data, id, addresses)); } catch { failed += 1; }
    }
  }));
  if (wanted.length && failed === wanted.length) throw new Error("The PBX did not give any call record. Try again.");
  return { legs, read: wanted.length - failed, failed };
}
