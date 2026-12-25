// One call, ready to read: who called whom, what happened step by step, each phone with its call quality,
// the SIP messages and the PBX's event log. All of it is in the PBX's own call record.
import { parseQuality, rateLeg } from "./quality-v1.js";
import { cleanLog } from "./pbx-log-v1.js";

const MAX_LINES = 5000, MAX_MESSAGES = 1000, MAX_TEXT = 12_000;
const seconds = (value) => { const number = Number(value); return Number.isFinite(number) && number > 0 ? number : null; };
const length = (from, to) => (from && to && to >= from ? to - from : 0);
const text = (value, limit = 200) => String(value ?? "").slice(0, limit);
// Keys pressed during a call can be a voicemail PIN or a card number.
const hideKeys = (value) => value.replace(/^(\s*Signal\s*=).*$/gim, "$1 [hidden]").replace(/\b(DTMF\b[^\d\r\n]{0,24})[\d*#]+/gi, "$1[hidden]");
const clean = (value) => hideKeys(cleanLog(value));

export function party(value) {
  const found = /^\s*"?([^"<]*?)"?\s*<(?:sips?|tel):([^@>;]+)/.exec(String(value || ""));
  if (!found) return { name: "", number: text(String(value || "").replace(/^sips?:|@.*$/g, ""), 80) };
  return { name: found[1] === found[2] ? "" : text(found[1], 80), number: text(found[2], 80) };
}

// The record keeps the SIP messages of a leg as one text. A small JSON line stands before each message.
export function readPackets(packets) {
  const all = String(packets || ""), marks = [...all.matchAll(/^\{"src":"[^\r\n]*\}\r?\n/gm)];
  return marks.map((mark, i) => {
    let head; try { head = JSON.parse(mark[0]); } catch { return null; }
    const raw = clean(all.slice(mark.index + mark[0].length, marks[i + 1]?.index ?? all.length)).trim();
    return { at: seconds(head.time), from: text(head.src, 80), to: text(head.dst, 80), line: raw.split(/\r?\n/)[0].slice(0, 300), method: (/^CSeq:\s*\d+\s+(\w+)/im.exec(raw) || [])[1] || "", raw: raw.slice(0, MAX_TEXT) };
  }).filter((message) => message && message.line);
}

const host = (address) => String(address || "").replace(/:\d+$/, "");
const pick = (block, pattern) => (pattern.exec(block) || [])[1] || "";

function readLeg(leg, kind) {
  const report = String(leg.quality || ""), own = report.split("RemoteMetrics:")[0], quality = parseQuality(report), rating = rateLeg(quality);
  const trunk = kind === "trunk", start = seconds(leg.start), connect = seconds(leg.connect), end = seconds(leg.end);
  const remote = /RemoteAddr:IP=(\S+) PORT=(\d+)/.exec(own), number = trunk ? "" : text(leg.extension, 80);
  return {
    kind, name: trunk ? text(leg["trunk-name"] || leg.trunk || leg.name || "Trunk", 80) : text(leg["extension-name"], 80), number,
    started: leg.direction === "I", device: text(leg.ua, 80), address: text(leg.ipadr, 80), media: remote ? `${remote[1]}:${remote[2]}` : "",
    codec: text(leg.codec, 40) || pick(own, /SessionDesc:[^\r\n]*\bPD=(\S+)/), callId: text(leg.callid, 200),
    start, connect, end, talked: length(connect, end), packets: Number(pick(own, /PACKETS=(\d+)/)) || null,
    quality: rating && { mos: rating.mos || null, lossPct: rating.lossPct, jitterMs: rating.jitterMs, rttMs: rating.rttMs, bad: rating.bad, why: rating.why },
    pbx: pick(own, /LocalAddr:IP=(\S+)/),
  };
}

// The PBX writes the same line every few seconds for as long as a recording runs. Those only hide the rest.
const shape = (line) => line.replace(/\d+/g, "#");
function readEvents(logs, start) {
  const list = (Array.isArray(logs) ? logs : []).filter((row) => row && typeof row === "object" && row.m), times = new Map(), met = new Set();
  for (const row of list) times.set(shape(String(row.m)), (times.get(shape(String(row.m))) || 0) + 1);
  list.sort((a, b) => a.t - b.t);
  // The first of them stays, so it is clear what repeats.
  const again = (key) => { if (times.get(key) <= 8) return false; const seen = met.has(key); met.add(key); return seen; };
  return list.slice(0, MAX_LINES).map((row) => ({ at: Math.max(0, (seconds(row.t) || start) - start), level: Number.isFinite(Number(row.l)) ? Number(row.l) : null, kind: text(row.c, 20).toUpperCase(), text: clean(text(row.m, 1500)), repeat: again(shape(String(row.m))) }));
}

export function readCallRecord(cdr) {
  const start = seconds(cdr.start) || 0, connect = seconds(cdr.connect), end = seconds(cdr.end);
  const raw = [...(cdr.extensionlegs || []).map((leg) => [leg, "phone"]), ...(cdr.trunklegs || []).map((leg) => [leg, "trunk"])].sort(([a], [b]) => Number(a.start) - Number(b.start));
  const legs = raw.map(([leg, kind]) => readLeg(leg, kind)), from = party(cdr.from), to = party(cdr.to);
  // "to" often holds only the number. The phone that answered knows its name.
  for (const who of [from, to]) who.name ||= legs.find((leg) => leg.number && leg.number === who.number)?.name || "";
  const messages = raw.flatMap(([leg], i) => readPackets(leg.packets).map((message) => ({ ...message, leg: i, sent: legs[i].pbx ? host(message.from) === legs[i].pbx : null }))).sort((a, b) => a.at - b.at);
  // The first goodbye that a phone or trunk sent, not the PBX passing it on.
  const bye = messages.find((message) => /^BYE /.test(message.line)), hungUp = bye && bye.sent === false ? legs[bye.leg] : null;
  const steps = (cdr.states || []).map((state) => {
    const ms = (key) => (Number(state[`duration${key}`]) || 0) / 1000, caller = state.type === "caller";
    return { at: seconds(state.start), kind: text(state.type, 40), caller, name: caller ? from.name || from.number : text(state["extension-name"] || state["account-name"], 80), number: caller ? from.number : text(state.extension || state.account, 80), menu: ms("ivr"), ring: ms("ring"), talk: ms("talk"), hold: ms("hold"), wait: ms("idle"), reason: text(state.reason, 120) };
  });
  const scores = legs.map((leg) => leg.quality?.mos).filter(Boolean);
  return {
    callId: text(cdr.callid || cdr.call_id, 200), from, to, start, end, answered: Boolean(connect), waited: length(start, connect || end), talked: length(connect, end),
    hungUp: hungUp && (hungUp.name || hungUp.number), mos: scores.length ? Math.min(...scores) : null, bad: legs.some((leg) => leg.quality?.bad),
    steps, legs: legs.map(({ pbx, ...leg }) => leg), messages: messages.slice(0, MAX_MESSAGES), events: readEvents(cdr.logs, start),
    cut: messages.length > MAX_MESSAGES || (cdr.logs || []).length > MAX_LINES,
    recordings: (cdr.recordings || []).filter((one) => !one.deleted).map((one) => ({ at: seconds(one.time), of: text(one["extension-name"] || one.extension || one.name || one.number, 80), file: text(one.file, 300).replace(/\/{2,}/g, "/") })),
  };
}
