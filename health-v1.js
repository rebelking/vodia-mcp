// Watches the PBX itself, next to its phones and trunks (watch-v1.js): does it answer at all, did it restart, is its disk
// filling up, is its license active, and are the certificates it really serves about to run out.
// It only reads. Problems go the same way as the others: an alert, the trouble card, the outage history.
import { connect } from "node:net";
import { settle } from "./watch-v1.js";

const MIN = 60_000, HOUR = 60 * MIN;
export const LIMITS = { misses: 3, disk: 85, diskBad: 95, diskOk: 82, certDays: 10 };
const clean = (value, max = 160) => String(value ?? "").replace(/[\u0000-\u001f\u007f<>`]+/g, " ").replace(/\s+/g, " ").trim().slice(0, max);
const age = (seconds) => seconds >= 172800 ? `${Math.round(seconds / 86400)} days` : seconds >= 5400 ? `${Math.round(seconds / 3600)} hours` : `${Math.max(1, Math.round(seconds / 60))} min`;

// Can a connection be opened? "open", "refused" (the machine is there, nothing listens) or "silent".
export const knock = (host, port, ms = 5000) => new Promise((done) => { const socket = connect({ host, port }), end = (answer) => { socket.destroy(); done(answer); }; socket.setTimeout(ms, () => end("silent")); socket.once("connect", () => end("open")); socket.once("error", (error) => end(error?.code === "ECONNREFUSED" ? "refused" : error?.code === "ENOTFOUND" || error?.code === "EAI_AGAIN" ? "no name" : "silent")); });

// What a PBX that can't be read means.
export async function whyNoAnswer(message, { host, port, tryDoor = knock }) {
  if (/HTTP 40[13]\b/.test(message)) return { title: "PBX refuses the MCP login", detail: "The PBX answers, but it no longer accepts this server's username and password, so nothing is being watched. Check them on the Connections page." };
  const door = await tryDoor(host, port);
  if (door === "open") return { title: "PBX not answering", detail: `The machine is up and port ${port} is open, but the PBX gives no proper answer. It may be overloaded or still starting. If it stays like this, restart the PBX.` };
  if (door === "refused") return { title: "PBX not answering", detail: `The machine is up, but nothing listens on port ${port}. The PBX service has stopped. Start it on the server.` };
  if (door === "no name") return { title: "PBX not answering", detail: `The name ${host} can't be found. Check its DNS record.` };
  if (await tryDoor("1.1.1.1", 443) !== "open") return { title: "PBX not answering", detail: "This MCP server has no internet connection right now, so it can't tell how the PBX is." };
  return { title: "PBX not answering", detail: `Nothing at ${host} answers on port ${port}. The server is off, or its network or firewall is down. Check it at your hosting provider.` };
}

const state = { open: new Map() };
export const healthIssues = () => [...state.open.values()];
export function createHealthWatch({ readPbx, pbx, certificates = async () => [], onEvent = () => {}, onRecord = () => {}, audit = () => {}, tryDoor = knock, now = () => Date.now() }) {
  const { host, port } = pbx; let misses = 0, uptime = null, gone = null, disk = null, license = null, certs = [], certsAt = 0, restarts = [];
  const issue = (id, title, detail) => ({ id: `system:${id}`, kind: "system", domain: host, title, detail, account: null });
  const BACK = { "PBX not answering": "PBX answers again", "PBX refuses the MCP login": "PBX accepts the MCP login again", "PBX license is not active": "PBX license is active again" };
  function raise(event) { try { onRecord(event); } catch {} audit(event.type === "trouble" ? "pbx_trouble" : "pbx_recovered", { domain: event.domain, title: event.title }); try { onEvent(event); } catch {} }
  const once = (event) => { raise(event); try { onRecord({ ...event, type: "recovered" }); } catch {} };
  let lookedAt = 0; // when a look was finished, also one that found the PBX silent
  async function look() {
    let status = null;
    try { status = await readPbx("get_rest_system_status", {}); if (!status || typeof status !== "object" || !status.version) throw new Error("no status"); misses = 0; gone = null; }
    catch (error) { misses += 1; if (misses >= LIMITS.misses && !gone) { const why = await whyNoAnswer(String(error?.message || error), { host, port, tryDoor }); gone = issue(/login/.test(why.title) ? "login" : "answer", why.title, why.detail); } }
    if (status) {
      const up = Number(status.uptime), full = parseInt(String(status.fsstat ?? ""), 10);
      if (Number.isFinite(up)) { if (uptime !== null && up < uptime - 60) restarts.push({ before: uptime, up }); uptime = up; }
      if (Number.isFinite(full)) disk = full >= LIMITS.disk || (disk && full >= LIMITS.diskOk) ? issue("disk", "PBX disk is filling up", `The disk is ${full}% full. ${full >= LIMITS.diskBad ? "Recordings, voicemail and logs will soon stop being saved." : "Old recordings, logs and captures are the usual cause."}`) : null;
      try { const read = await readPbx("get_rest_system_license", {}); license = read?.licensed === false ? issue("license", "PBX license is not active", "Calls can stop working. Check the license on the PBX, and if the PBX can reach license.vodia.com.") : null; } catch {}
      if (now() - certsAt > 12 * HOUR) { certsAt = now(); try { const soon = (await certificates()).filter((row) => Number.isFinite(row.daysLeft) && row.daysLeft <= LIMITS.certDays); certs = soon.length ? [issue("certificates", soon.some((row) => row.daysLeft < 0) ? "PBX certificate has expired" : "PBX certificate runs out soon", `${soon.slice(0, 4).map((row) => `${clean(row.host, 80)}: ${row.daysLeft < 0 ? "expired" : `${row.daysLeft} days left`}`).join(", ")}${soon.length > 4 ? ` and ${soon.length - 4} more` : ""}. Automatic renewal did not work. Port 80 must be reachable from the internet for it.`)] : []; } catch (error) { audit("certificates_not_checked", { reason: clean(error?.message) }); } }
    }
    lookedAt = now();
    const at = new Date(lookedAt);
    for (const event of settle(state.open, [gone, disk, license, ...certs].filter(Boolean), at)) { if (event.type === "recovered") event.title = BACK[event.title] || (/disk/.test(event.title) ? "PBX disk has room again" : /certificate/.test(event.title) ? "PBX certificate is renewed" : event.title); raise(event); }
    // A restart is over when it is seen. It is told once, and does not stay open.
    for (const { before, up } of restarts.splice(0)) once({ type: "trouble", at: at.toISOString(), since: at.toISOString(), once: true, ...issue(`restart:${at.getTime()}`, "PBX restarted", `The PBX started again ${age(up)} ago, after running for ${age(before)}. If nobody did this on purpose, look at the log of that moment.`) });
    return healthIssues();
  }
  let timer = null, running = false, stopped = false;
  function start({ everyMs = Number(process.env.VODIA_HEALTH_EVERY_MS) || MIN, firstMs = Number(process.env.VODIA_HEALTH_EVERY_MS) || 20_000 } = {}) {
    if (process.env.VODIA_WATCH === "off") return { stop() {} };
    const next = (ms) => { if (stopped) return; timer = setTimeout(async () => { if (!running) { running = true; try { await look(); } catch (error) { audit("health_watch_failed", { reason: clean(error?.message) }); } finally { running = false; } } next(everyMs); }, ms); timer.unref?.(); };
    next(firstMs); return { stop() { stopped = true; clearTimeout(timer); } };
  }
  return { look, start, lookedAt: () => lookedAt };
}
export const resetHealth = () => state.open.clear();
