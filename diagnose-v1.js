// Phone trouble diagnosis: reads what the PBX already knows about one extension (its registrations, the
// registration history, recent calls with their quality reports, and a packet capture when there is one)
// and says where the problem most likely is, with the lines that prove it.
// Where: "phone", "customer network", "internet", "pbx", "carrier" or "unknown".

import { parseQuality, rateLeg, sidesOf, nameOfSide } from "./quality-v1.js";

export const SYMPTOMS = {
  one_way_audio: "One-way or no audio",
  bad_quality: "Choppy, robotic or bad audio",
  dropped_calls: "Calls drop",
  registration_drops: "Phone loses registration",
  other: "Something else",
};
export const SEGMENTS = [
  { id: "phone", name: "Phone" },
  { id: "customer network", name: "Customer network" },
  { id: "internet", name: "Internet" },
  { id: "pbx", name: "Vodia PBX" },
  { id: "carrier", name: "Carrier" },
];

const PRIVATE = /^(?:10\.|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/;
export const isPrivateIp = (ip) => PRIVATE.test(String(ip || ""));
const hostOf = (contact) => (/@\[?([0-9a-f.:]+?)\]?(?::(\d+))?[;>]/i.exec(String(contact || "")) || [])[1] || null;
const portOf = (contact) => Number((/@\[?[0-9a-f.:]+?\]?:(\d+)/i.exec(String(contact || "")) || [])[1] || 5060);
const addrOf = (adr) => { const m = /^(\w+):\[?([0-9a-f.:]+?)\]?:(\d+)$/i.exec(String(adr || "")); return m ? { transport: m[1].toLowerCase(), ip: m[2], port: Number(m[3]) } : null; };
const when = (seconds) => (seconds ? new Date(seconds * 1000).toISOString().replace("T", " ").slice(0, 16) + " UTC" : "");
const minutes = (s) => (s >= 3600 ? `${Math.round(s / 360) / 10} h` : s >= 60 ? `${Math.round(s / 6) / 10} min` : `${Math.round(s)} s`);

// What the phone says about itself now: private address behind NAT, transport, and more than one device.
export function readRegistrations(rows, extension) {
  const mine = (Array.isArray(rows) ? rows : []).filter((row) => String(row?.user) === String(extension) && row?.contact && !row.event);
  return mine.map((row) => {
    const seen = addrOf(row.adr), host = hostOf(row.contact);
    return { ua: row.ua || "", contact: row.contact, address: row.adr || "", transport: seen?.transport || "", publicIp: seen?.ip || "", publicPort: seen?.port || null, contactIp: host, contactPort: portOf(row.contact), behindNat: Boolean(host && seen && host !== seen.ip), privateContact: isPrivateIp(host) };
  });
}

const DAY = 86400, NIGHTLY_WINDOW = 600, NIGHTLY_MIN_DAYS = 3;
// Drops at the same time of day on three or more days point at something scheduled. Other drops do not hide
// the pattern, but a phone that drops all day long would hit any time of day, so that is not called a pattern.
export function findNightly(drops, days = 0) {
  let best = null;
  for (const center of drops) {
    const hits = drops.filter((d) => { const off = (((d.at - center.at) % DAY) + DAY) % DAY; return Math.min(off, DAY - off) <= NIGHTLY_WINDOW; });
    const dates = new Set(hits.map((d) => Math.round((d.at - center.at) / DAY)));
    if (dates.size >= NIGHTLY_MIN_DAYS && (!best || dates.size > best.dates || (dates.size === best.dates && hits.length > best.drops.length))) best = { dates: dates.size, drops: hits };
  }
  if (!best) return null;
  // How many other drops a window this long would catch by chance.
  const byChance = ((drops.length - best.drops.length) / Math.max(1, days)) * ((2 * NIGHTLY_WINDOW) / DAY);
  if (byChance > 0.2) return null;
  const lengths = best.drops.map((d) => d.seconds);
  return { nights: best.dates, at: best.drops[0].at, drops: best.drops, shortest: Math.min(...lengths), longest: Math.max(...lengths), short: best.drops.every((d) => d.back && d.seconds <= 300) };
}
// Did another phone drop at (nearly) the same moments? Used to tell one phone's trouble from the whole tenant's.
export const droppedTogether = (moments, drops, within = 120) => moments.filter((at) => drops.some((d) => Math.abs(d.at - at) <= within)).length;

// The PBX names US time zones by their daylight-saving short form. Anything else is shown in UTC only.
const ZONES = { EDT: "America/New_York", CDT: "America/Chicago", MDT: "America/Denver", PDT: "America/Los_Angeles" };
export function clockText(seconds, tz) {
  const utc = `${new Date(seconds * 1000).toISOString().slice(11, 16)} UTC`;
  const zone = ZONES[String(tz || "")] || (/^[A-Z][A-Za-z_]+\/[A-Za-z_/+-]+$/.test(String(tz || "")) ? tz : null);
  if (!zone) return utc;
  try { return `${new Intl.DateTimeFormat("en-US", { hour: "numeric", minute: "2-digit", timeZone: zone }).format(new Date(seconds * 1000)).replace(/\u202f/g, " ")} tenant time (${utc})`; } catch { return utc; }
}

// One extension can have a desk phone, a browser and an app at the same time, and the PBX keeps one history for all.
// A device is known by its own ID (sip.instance), or else by its make and model.
const deviceOf = (row) => (/urn:uuid:([0-9a-f-]{36})/i.exec(String(row.contact || "")) || [])[1]?.toLowerCase() || String(row.ua || "").split(/\s+/).slice(0, 2).join(" ");
const deviceName = (ua) => String(ua || "").split(/\s+/).slice(0, 2).join(" ");
// The user portal in a web browser. It signs off whenever the tab is closed or the computer sleeps.
const isBrowser = (row) => /;wrtc=true\b/i.test(String(row.contact || "")) || /^(?:Chrome|Firefox|Safari|Edg|Edge|Opera)\//i.test(String(row.ua || ""));

// The registration history: how often it dropped, for how long, and whether the public address moved.
// Each device is followed on its own: a phone that signs in is not the browser that signed off coming back.
export function readRegistrationHistory(rows, now = Date.now() / 1000) {
  const list = (Array.isArray(rows) ? rows : []).filter((row) => row && row.time).sort((a, b) => a.time - b.time);
  const drops = [], firstSeen = new Map();
  for (const [i, row] of list.entries()) if (!firstSeen.has(deviceOf(row))) firstSeen.set(deviceOf(row), i);
  for (let i = 0; i < list.length; i += 1) {
    if (list[i].registered !== false) continue;
    const device = deviceOf(list[i]), browser = isBrowser(list[i]), later = list.slice(i + 1).filter((row) => row.registered);
    // A new desk phone that was never seen before took the place of one that never came back.
    const back = later.find((row) => deviceOf(row) === device) || (browser ? undefined : later.find((row) => !isBrowser(row) && firstSeen.get(deviceOf(row)) > i));
    drops.push({ at: list[i].time, seconds: back ? back.time - list[i].time : now - list[i].time, back: Boolean(back), address: list[i].adr || "", device: deviceName(list[i].ua), ...(browser ? { browser: true } : {}) });
  }
  // Two devices in two places have two addresses, and nothing moved. Only one device that shows several did.
  const seenAt = new Map();
  for (const row of list.filter((item) => !isBrowser(item))) { const ip = addrOf(row.adr)?.ip; if (ip) seenAt.set(deviceOf(row), (seenAt.get(deviceOf(row)) || new Set()).add(ip)); }
  const addresses = [...seenAt.values()].reduce((most, ips) => (ips.size > most.length ? [...ips] : most), []);
  const ports = [...new Set(list.map((row) => row.adr).filter(Boolean))];
  const span = list.length ? Math.max(1, (list.at(-1).time - list[0].time) / 86400) : 0;
  const phones = drops.filter((d) => !d.browser), nightly = findNightly(phones, span);
  return { events: list.length, days: Math.round(span * 10) / 10, drops, publicIps: addresses, addresses: ports, daily: Boolean(nightly), nightly, longest: phones.reduce((a, d) => Math.max(a, d.seconds), 0) };
}

// One call record: how long it lasted, and each leg's quality.
export function readCall(cdr) {
  const legs = [];
  for (const [leg, isTrunk] of sidesOf(cdr)) {
    const rating = rateLeg(parseQuality(leg.quality));
    legs.push({ kind: isTrunk ? "trunk" : "extension", name: nameOfSide(leg, isTrunk), ...(rating || { bad: false, why: [], noReport: true }) });
  }
  const start = Number(cdr?.start) || 0, connect = Number(cdr?.connect) || 0, end = Number(cdr?.end) || 0;
  return { id: cdr?.id ?? null, at: start, talked: connect && end ? Math.round(end - connect) : 0, answered: Boolean(connect), legs, pcap: Boolean(cdr?.pcap) };
}

// SIP and SDP out of a capture, with the address each packet came from (Ethernet, Linux cooked or raw IP).
export function readCapture(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 24) return [];
  const magic = buffer.subarray(0, 4).toString("hex");
  const le = magic === "d4c3b2a1" || magic === "4d3cb2a1";
  if (!le && !["a1b2c3d4", "a1b23c4d"].includes(magic)) return [];
  const r32 = (o) => (le ? buffer.readUInt32LE(o) : buffer.readUInt32BE(o));
  const link = r32(20), linkLen = link === 1 ? 14 : link === 113 ? 16 : link === 276 ? 20 : link === 101 || link === 228 ? 0 : 14;
  const out = [];
  let at = 24;
  while (at + 16 <= buffer.length && out.length < 1000) {
    const secs = r32(at), included = r32(at + 8);
    at += 16;
    if (included > buffer.length - at) break;
    const pkt = buffer.subarray(at, at + included); at += included;
    let ipAt = linkLen;
    if (link === 1 && pkt.length > 14 && pkt.readUInt16BE(12) === 0x8100) ipAt = 18;
    if (pkt.length < ipAt + 20 || pkt[ipAt] >> 4 !== 4) continue;
    const ihl = (pkt[ipAt] & 15) * 4, proto = pkt[ipAt + 9];
    const src = [...pkt.subarray(ipAt + 12, ipAt + 16)].join("."), dst = [...pkt.subarray(ipAt + 16, ipAt + 20)].join(".");
    const l4 = ipAt + ihl;
    if (proto !== 17 && proto !== 6) continue;
    const sport = pkt.readUInt16BE(l4), dport = pkt.readUInt16BE(l4 + 2);
    const dataAt = proto === 17 ? l4 + 8 : l4 + ((pkt[l4 + 12] >> 4) * 4);
    const text = pkt.subarray(dataAt).toString("latin1");
    if (!/^(?:[A-Z]+ \S+ SIP\/2\.0|SIP\/2\.0 \d{3})/.test(text)) continue;
    const head = text.split(/\r?\n\r?\n/)[0], body = text.slice(head.length).trim();
    const line = head.split(/\r?\n/)[0];
    const header = (name, short) => (new RegExp(`^(?:${name}${short ? `|${short}` : ""})\\s*:\\s*(.*)$`, "im").exec(head) || [])[1] || "";
    const sdpIp = (/^c=IN IP4 (\S+)/m.exec(body) || [])[1] || null;
    const media = (/^m=audio (\d+)/m.exec(body) || [])[1] || null;
    const direction = (/^a=(sendrecv|sendonly|recvonly|inactive)\s*$/m.exec(body) || [])[1] || (body ? "sendrecv" : null);
    out.push({ time: secs, src, dst, sport, dport, line, method: /^SIP/.test(line) ? null : line.split(" ")[0], code: /^SIP\/2\.0 (\d{3})/.test(line) ? Number(line.slice(8, 11)) : null, cseq: header("CSeq"), reason: header("Reason"), contact: header("Contact", "m"), via: header("Via", "v"), ua: header("User-Agent") || header("Server"), sdpIp, media: media ? Number(media) : null, direction });
  }
  return out;
}

// Turns the evidence into a verdict. Each finding names a place, how strongly it points there, and its proof.
export function diagnose({ symptom = "other", extension, registrations = [], history = null, calls = [], capture = [], pbxIps = [], rebootPhones = null, tz = "", others = null, sound = null }) {
  const findings = [];
  const add = (where, weight, headline, proof, source, fix) => findings.push({ where, weight, headline, proof, source, fix });
  const regs = registrations;
  let oneDrop = false;
  let expected = false;

  // Registration
  if (!regs.length && (symptom === "registration_drops" || symptom === "other")) add("phone", 3, `Extension ${extension} is not registered right now.`, "The PBX has no registration for it at this moment.", "Registrations", "Check the phone has power and network, and that its SIP account (user, password, server) matches the PBX.");
  if (regs.length > 1) add("phone", 1, `${regs.length} devices are registered to ${extension}.`, regs.map((r) => `${r.ua || "unknown device"} from ${r.address}`).join("; "), "Registrations", "If only one should be, remove the old one: two phones fighting over a line cause missed and dropped calls.");
  for (const r of regs) {
    if (r.behindNat && r.privateContact) {
      const sameUdpPort = r.transport === "udp" && r.publicPort === r.contactPort && r.publicPort === 5060;
      add("customer network", ["one_way_audio", "dropped_calls"].includes(symptom) && sameUdpPort ? 2 : 1, `The phone is behind NAT: it calls itself ${r.contactIp}, the PBX sees ${r.publicIp}.`, `Contact ${r.contact}, received from ${r.address}.`, "Registrations",
        sameUdpPort ? "UDP 5060 kept the same public port, which is typical of a router with SIP ALG turned on. Turn SIP ALG off on the customer's router, or move the phone to TLS or TCP." : "NAT itself is normal. If audio is one-way, check SIP ALG and the firewall on the customer's router.");
    }
    if (r.transport === "udp" && (symptom === "registration_drops" || symptom === "dropped_calls")) add("customer network", 1, "The phone uses UDP.", `Registered over ${r.address}.`, "Registrations", "UDP NAT mappings on many routers expire after 30 to 120 seconds of silence. Use TCP or TLS, or a shorter registration or keep-alive interval.");
  }
  if (history) {
    // Drops that come back every night are looked at on their own; the rest are still real drops.
    const nightly = history.nightly || null;
    const lost = history.drops.filter((d) => !d.browser && d.seconds >= 30 && !nightly?.drops.includes(d));
    const closed = history.drops.filter((d) => d.browser);
    if (closed.length) add("phone", 0, `Not a fault: ${extension} was also signed in from a web browser, which signed off ${closed.length} time${closed.length === 1 ? "" : "s"}.`, closed.slice(-4).map((d) => `${when(d.at)}: ${d.device || "browser"}`).join("; "), "Registration history",
      "A browser signs off when its tab is closed or the computer sleeps. These are left out of the verdict and don't touch the desk phone.");
    if (nightly) {
      const at = clockText(nightly.at, tz), short = nightly.short;
      const took = Math.round(nightly.shortest) === Math.round(nightly.longest) ? minutes(nightly.longest) : `${minutes(nightly.shortest)} to ${minutes(nightly.longest)}`;
      const together = others?.checked ? ` ${others.together} of ${others.checked} other phones checked on this tenant dropped at the same moments.` : "";
      const proof = `${nightly.drops.slice(-7).map((d) => when(d.at)).join("; ")}.${together}`;
      if (rebootPhones === true && short) {
        expected = true;
        add("pbx", 0, `Expected: it drops for ${took} at about ${at}, on ${nightly.nights} nights. Most likely the PBX's own nightly phone reboot.`, `${proof} The tenant setting reboot_phones is on.`, "Registration history and tenant settings",
          "Nothing is broken. These drops are left out of the verdict. To stop them, turn off reboot_phones in the tenant settings; to stop alerts for them, set a quiet time on the Watch list page.");
      } else {
        const whole = others?.checked > 0 && others.together === others.checked;
        add(short && !whole ? "phone" : "customer network", symptom === "registration_drops" ? 3 : 2, `It drops at the same time every day, about ${at}, on ${nightly.nights} days, for ${took}.`,
          `${proof}${rebootPhones === true ? " The tenant setting reboot_phones is on, but a reboot does not take this long." : rebootPhones === false ? " The tenant setting reboot_phones is off, so the PBX is not rebooting it." : " The tenant setting reboot_phones could not be read."}`, "Registration history",
          short ? "That pattern is scheduled: the phone's own nightly reboot or auto-provisioning (check its schedule), or a router set to restart at night." : "Something on the customer's side runs on a schedule: a router reboot, an ISP lease renewal or a power timer.");
      }
    }
    if (lost.length) {
      // One drop with the same address says nothing about where it went wrong: an unplugged phone looks the same.
      oneDrop = lost.length === 1 && history.publicIps.length <= 1;
      const longest = lost.reduce((most, d) => Math.max(most, d.seconds), 0);
      add(history.publicIps.length > 1 ? "internet" : "customer network", symptom !== "registration_drops" ? 1 : oneDrop ? 2 : 3, `Registration dropped ${lost.length}${nightly ? " other" : ""} time${lost.length === 1 ? "" : "s"} in ${history.days} days, the longest for ${minutes(longest)}.`,
        lost.slice(-4).map((d) => `${when(d.at)}: ${d.device ? `${d.device} ` : ""}gone ${d.back ? `for ${minutes(d.seconds)}` : "and not back yet"}`).join("; "), "Registration history",
        history.publicIps.length > 1 ? "The customer's public IP changed between registrations; their internet connection or router restarted." : oneDrop ? "One drop is not a pattern: the phone may have been unplugged, restarted or moved. Ask what happened at that time, and look again if it comes back."
          : "The phone stopped refreshing its registration while its address stayed the same: power, the local network or the router's NAT table.");
    }
    if (history.publicIps.length > 1) add("internet", 1, `The customer's public IP changed ${history.publicIps.length - 1} time${history.publicIps.length === 2 ? "" : "s"}.`, history.publicIps.join(" \u2192 "), "Registration history", "A changing public IP drops every phone at once. A static IP or a stable connection fixes it.");
  }

  // Calls and quality
  const answered = calls.filter((c) => c.answered);
  const near32 = answered.filter((c) => c.talked >= 29 && c.talked <= 34);
  if (near32.length && (symptom === "dropped_calls" || symptom === "other")) add("customer network", 3, `${near32.length} of ${answered.length} recent calls ended after about 32 seconds.`, near32.slice(0, 4).map((c) => `call ${c.id}: ${c.talked} s`).join("; "), "Call records", "A call that dies at 32 seconds is a SIP ACK that never arrived: almost always NAT or SIP ALG on the customer's router. Turn SIP ALG off, or use TLS.");
  const badExt = [], badTrunk = [];
  for (const c of calls) for (const leg of c.legs) if (leg.bad) (leg.kind === "trunk" ? badTrunk : badExt).push({ call: c.id, ...leg });
  const rated = calls.filter((c) => c.legs.some((l) => !l.noReport));
  // The comparison with other phones says more than this phone's calls alone, so it takes the place of the next three lines.
  const compared = Boolean(sound) && sound.where !== "unknown", wantsSound = ["bad_quality", "one_way_audio", "other"].includes(symptom);
  if (compared) add(sound.where, wantsSound ? { high: 5, medium: 3, low: 2 }[sound.sure] : 1, sound.headline, sound.because.join(" "), "Compared with the other phones", sound.steps[0]);
  if (!compared && badExt.length && !badTrunk.length) add("customer network", symptom === "bad_quality" ? 3 : 2, `${new Set(badExt.map((b) => b.call)).size} of ${rated.length} rated calls sounded bad on the phone's side only.`, badExt.slice(0, 4).map((b) => `call ${b.call}: ${b.why.join(", ")}`).join("; "), "Call quality (RTCP-XR)", "The trunk side of the same calls was clean, so the loss happens between the phone and the PBX: the customer's LAN, Wi-Fi, router or upload bandwidth. Check QoS and that nobody saturates the upload.");
  if (!compared && badTrunk.length && !badExt.length) add("carrier", symptom === "bad_quality" ? 3 : 2, `${new Set(badTrunk.map((b) => b.call)).size} rated calls sounded bad on the trunk side only.`, badTrunk.slice(0, 4).map((b) => `call ${b.call} (trunk ${b.name}): ${b.why.join(", ")}`).join("; "), "Call quality (RTCP-XR)", "The phone side was clean, so the problem is between the PBX and the carrier. Send the carrier the call times.");
  if (!compared && badTrunk.length && badExt.length) add("pbx", 2, "Both the phone side and the trunk side of calls sounded bad.", `${badExt.length} phone legs and ${badTrunk.length} trunk legs crossed the limits.`, "Call quality (RTCP-XR)", "When both sides are bad at once, look at the PBX host: its CPU, its network link and its upload bandwidth.");
  if (rated.length && !badExt.length && !badTrunk.length && symptom === "bad_quality") add("phone", 1, `All ${rated.length} rated calls were within limits.`, "No packet loss, jitter or delay over the limits on either side.", "Call quality (RTCP-XR)", "The network looks clean on these calls. Check the handset or headset, the volume and echo settings, or ask for the time of a bad call.");

  // Packet capture
  if (capture.length) {
    const invites = capture.filter((m) => m.method === "INVITE" || (m.code === 200 && /INVITE/i.test(m.cseq)));
    for (const m of invites) {
      if (m.sdpIp && isPrivateIp(m.sdpIp) && !isPrivateIp(m.src)) add("customer network", symptom === "one_way_audio" ? 4 : 2, `The phone told the PBX to send audio to ${m.sdpIp}, a private address, but its packets came from ${m.src}.`, `${m.line} from ${m.src}: c=IN IP4 ${m.sdpIp}`, "Packet capture", "The audio address in the SDP was not translated by the router, so audio to the phone goes nowhere. Turn SIP ALG off (it often does this half-way) or enable STUN on the phone; the PBX's NAT handling then takes over.");
      if (m.direction && m.direction !== "sendrecv") add(m.ua && /vodia/i.test(m.ua) ? "pbx" : "phone", 1, `The ${m.method ? "INVITE" : "answer"} offered audio as ${m.direction}.`, `${m.line}: a=${m.direction}`, "Packet capture", "That is right for hold; outside hold, audio only flows one way. Check the phone's hold and music-on-hold settings.");
    }
    const ok = capture.find((m) => m.code === 200 && /INVITE/i.test(m.cseq));
    if (ok) {
      const acked = capture.some((m) => m.method === "ACK" && m.time >= ok.time);
      const resent = capture.filter((m) => m.code === 200 && /INVITE/i.test(m.cseq)).length;
      if (!acked && resent > 1) add("customer network", 4, `The 200 OK was sent ${resent} times and never acknowledged.`, `${ok.line} ${ok.src} \u2192 ${ok.dst}, no ACK came back`, "Packet capture", "The PBX never got the ACK, so it ends the call after about 32 seconds. This is NAT or SIP ALG on the customer's router.");
    }
    const bye = capture.find((m) => m.method === "BYE");
    if (bye && (symptom === "dropped_calls" || symptom === "other")) {
      const fromPbx = pbxIps.includes(bye.src) || /vodia/i.test(bye.ua || "");
      add(fromPbx ? "pbx" : "phone", 1, `The call was hung up by ${fromPbx ? "the PBX" : `the other side (${bye.src})`}.`, `${bye.line} from ${bye.src}${bye.reason ? `, Reason: ${bye.reason}` : ""}`, "Packet capture", fromPbx ? "Check the reason: a session timer, a missing ACK or a trunk limit." : "The phone or the far end ended the call; if nobody pressed a key, check the phone's session timer and its network.");
    }
    const fails = capture.filter((m) => m.code >= 400 && m.code !== 401 && m.code !== 407);
    if (fails.length) add(fails.some((f) => f.code >= 500) ? "carrier" : "phone", 1, `The call got a ${fails[0].code} error.`, `${fails[0].line} from ${fails[0].src}`, "Packet capture", "This is a signaling failure rather than an audio problem; the code says who refused the call.");
  }

  // Score the places.
  const scores = Object.fromEntries(SEGMENTS.map((s) => [s.id, 0]));
  for (const f of findings) scores[f.where] += f.weight;
  const ranked = Object.entries(scores).sort((a, b) => b[1] - a[1]);
  const [where, top] = ranked[0], second = ranked[1][1];
  // Only the planned nightly reboot, plus general notes such as "behind NAT": there is no fault to place.
  const noFault = expected && !findings.some((f) => f.weight > 1);
  const verdict = top === 0 || noFault ? "unknown" : where;
  // Nothing but one drop, plus general notes such as "behind NAT".
  const thin = oneDrop && symptom === "registration_drops" && findings.filter((f) => f.weight > 1).length === 1;
  const confidence = verdict === "unknown" ? "none" : thin ? "low" : top >= 4 && top >= second * 2 ? "high" : top >= 2 && top > second ? "medium" : "low";
  const name = SEGMENTS.find((s) => s.id === verdict)?.name || (noFault ? "No fault found" : "Not clear yet");
  const headline = noFault ? "No fault found: the only drops are at the time of the PBX's nightly phone reboot." : verdict === "unknown" ? "Not enough evidence yet to say where the problem is."
    : thin ? "One unexplained drop: it could be the phone or the customer network, and it is too little to say which."
    : `Most likely the ${name.toLowerCase()}${verdict === "pbx" ? "" : ", not the Vodia PBX"}.`;
  const needMore = [];
  if (!calls.some((c) => c.pcap) && ["one_way_audio", "dropped_calls"].includes(symptom)) needMore.push("Turn on packet capture for this extension, make a test call that shows the problem, and run the check again. The capture proves where the audio goes.");
  if (!rated.length && symptom === "bad_quality") needMore.push("None of the recent calls carried a quality report. Turn on RTCP-XR on the phone, or capture a bad call.");
  if (!history?.events && symptom === "registration_drops") needMore.push("There is no registration history yet for this extension.");
  return { symptom, symptomText: SYMPTOMS[symptom] || symptom, extension, verdict, verdictName: name, confidence, headline, nightlyReboot: expected, scores, findings: findings.sort((a, b) => b.weight - a.weight), needMore, segments: SEGMENTS };
}
