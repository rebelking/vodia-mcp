// Call quality from the PBX's own call records. Each call leg in a CDR carries an RTCP-XR "quality"
// report (VQSessionReport) with the PBX's view (LocalMetrics) and, when the phone sends it, the phone's
// view (RemoteMetrics): MOS, packet loss, jitter and round-trip delay. This file reads those reports and
// says which calls sounded bad, so the trouble watch can warn before people complain about choppy calls.

// A leg sounds bad when any of these is crossed (common VoIP rules of thumb).
export const LIMITS = { mos: 3.6, lossPct: 3, jitterMs: 40, rttMs: 400 };
// Seconds. A shorter call side proves nothing about the sound.
export const SHORTEST = 5;

const num = (text, key) => {
  const match = new RegExp(`(?:^|[\\s:])${key}=([0-9.]+)`).exec(text);
  return match ? Number(match[1]) : null;
};

// One side's metrics block: MOS (listening), packet loss %, jitter ms, round-trip delay ms.
function readBlock(block) {
  if (!block) return null;
  const mos = num(block, "MOSLQ") ?? num(block, "MOSCQ");
  const loss = num(block, "NLR");
  const jitter = num(block, "IAJ");
  const rtt = num(block, "RTD");
  if (mos === null && loss === null && jitter === null && rtt === null) return null;
  return { mos, lossPct: loss, jitterMs: jitter, rttMs: rtt };
}

// The two sides of one VQSessionReport.
export function parseQuality(text) {
  const report = String(text || "");
  if (!/VQSessionReport/.test(report)) return null;
  const at = report.indexOf("RemoteMetrics:");
  const own = at >= 0 ? report.slice(0, at) : report, local = readBlock(own);
  const remote = at >= 0 ? readBlock(report.slice(at)) : null;
  // Both sides count jitter in sound samples: 15 at 8000 samples a second is 1.9 ms, as the PBX's call page shows.
  // G.722 says 16000 but its clock runs at 8000 (RFC 3551).
  const rate = /\bPD=G722\b/i.test(own) ? 8000 : num(own, "SR");
  for (const side of [local, remote]) {
    if (side?.jitterMs && rate) side.jitterMs = Math.round((side.jitterMs / rate) * 10_000) / 10;
    // When the sound switches to another source (a transfer, hold), the PBX can count minutes or hours of jitter. No call has that.
    if (side?.jitterMs >= 1000) side.jitterMs = null;
  }
  // The PBX itself has no jitter buffer line. When its side shows one, it copied the report of the phone at the other end
  // of the call, which that phone's own side has too. Only the jitter is still this phone's.
  if (local && /^JitterBuffer:/m.test(own)) Object.assign(local, { mos: null, lossPct: null, rttMs: null });
  const known = (side) => (side && Object.values(side).some((value) => value !== null) ? side : null);
  if (!known(local) && !known(remote)) return null;
  return { local: known(local), remote: known(remote) };
}

// The worst numbers of both sides, and why it is bad (empty when it sounded fine).
export function rateLeg(quality, limits = LIMITS) {
  const sides = [quality?.local, quality?.remote].filter(Boolean);
  if (!sides.length) return null;
  const pick = (key, worse) => sides.map((s) => s[key]).filter((v) => v !== null && v !== undefined).reduce((a, b) => (a === null ? b : worse(a, b)), null);
  const worst = { mos: pick("mos", Math.min), lossPct: pick("lossPct", Math.max), jitterMs: pick("jitterMs", Math.max), rttMs: pick("rttMs", Math.max) };
  const why = [];
  if (worst.mos !== null && worst.mos > 0 && worst.mos < limits.mos) why.push(`MOS ${worst.mos}`);
  if (worst.lossPct !== null && worst.lossPct >= limits.lossPct) why.push(`${worst.lossPct}% packet loss`);
  if (worst.jitterMs !== null && worst.jitterMs >= limits.jitterMs) why.push(`${worst.jitterMs} ms jitter`);
  if (worst.rttMs !== null && worst.rttMs >= limits.rttMs) why.push(`${worst.rttMs} ms delay`);
  return { ...worst, bad: why.length > 0, why };
}

// What was bad across several calls, each once with its worst number: "82 ms jitter", not "ms jitter".
const reasonName = (reason) => String(reason).replace(/^MOS\b.*/, "MOS").replace(/^[0-9.]+(?:%| ms)\s*/, "");
export function worstReasons(reasons) {
  const worst = new Map(), size = (text) => Number((/[0-9.]+/.exec(text) || [])[0]) || 0;
  for (const reason of reasons) {
    const name = reasonName(reason), had = worst.get(name);
    if (!had || (name === "MOS" ? size(reason) < size(had) : size(reason) > size(had))) worst.set(name, reason);
  }
  return [...worst.values()];
}

const who = (from) => { const m = /<sip:([^@>]+)@/.exec(String(from || "")); return m ? m[1] : String(from || "").slice(0, 40); };

// The sides of a call as [leg, isTrunk]. A call that rings someone's cell phone lists the carrier's leg twice, once under
// the extension. That is the carrier's sound, not the desk phone's, so it counts for the trunk only.
export function sidesOf(cdr) {
  const trunks = cdr?.trunklegs || [], lines = new Set(trunks.map((leg) => leg.callid).filter(Boolean));
  return [...(cdr?.extensionlegs || []).filter((leg) => !lines.has(leg.callid)).map((leg) => [leg, false]), ...trunks.map((leg) => [leg, true])];
}
// A trunk by its name. The PBX's "trunk" is often only a number.
export const nameOfSide = (leg, trunk) => String(trunk ? leg["trunk-name"] || leg.trunk || leg.name || "trunk" : leg.extension || "");

// Every leg of one call record, rated. A leg is named by its extension or its trunk.
export function rateCall(cdr) {
  const legs = [];
  for (const [leg, isTrunk] of sidesOf(cdr)) {
    if (leg.end && (leg.connect ? Number(leg.end) - Number(leg.connect) : 0) < SHORTEST) continue;
    const rating = rateLeg(parseQuality(leg.quality));
    if (!rating) continue;
    const name = nameOfSide(leg, isTrunk);
    legs.push({ target: isTrunk ? `trunk ${name}` : `extension ${name}`, kind: isTrunk ? "trunk" : "extension", name, ua: leg.ua ? String(leg.ua).slice(0, 60) : undefined, ...rating });
  }
  const worst = legs.reduce((a, b) => (a === null || (b.mos ?? 5) < (a.mos ?? 5) ? b : a), null);
  return {
    id: cdr?.id ?? null,
    callid: cdr?.callid || cdr?.call_id || null,
    from: who(cdr?.from), to: who(cdr?.to),
    at: cdr?.start ? new Date(Number(cdr.start) * 1000).toISOString() : null,
    legs,
    bad: legs.some((leg) => leg.bad),
    worstMos: worst ? worst.mos : null,
  };
}

// A short read of many calls: how many sounded bad, and which extensions or trunks they share.
export function summarize(calls) {
  const rated = calls.filter((call) => call.legs.length);
  const bad = rated.filter((call) => call.bad);
  const byTarget = new Map();
  for (const call of bad) for (const leg of call.legs.filter((l) => l.bad)) {
    const entry = byTarget.get(leg.target) || { target: leg.target, kind: leg.kind, name: leg.name, calls: 0, worstMos: null, why: new Set() };
    entry.calls += 1;
    if (leg.mos !== null && (entry.worstMos === null || leg.mos < entry.worstMos)) entry.worstMos = leg.mos;
    for (const reason of leg.why) entry.why.add(reason);
    byTarget.set(leg.target, entry);
  }
  const targets = [...byTarget.values()].map((t) => ({ ...t, why: worstReasons(t.why) })).sort((a, b) => b.calls - a.calls);
  const mosValues = rated.map((call) => call.worstMos).filter((v) => typeof v === "number" && v > 0);
  return { checked: rated.length, bad: bad.length, averageMos: mosValues.length ? Math.round((mosValues.reduce((a, b) => a + b, 0) / mosValues.length) * 100) / 100 : null, targets };
}
