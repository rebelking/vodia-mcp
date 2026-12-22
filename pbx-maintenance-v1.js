// Updating and restarting the PBX through its own API, the way its admin pages do it (captured on PBX 70.10):
// - versions:  https://cdn.vodia.net/builds/pbx/versions.json, a list of { name, url, date, notes }
// - update:    POST /rest/system/swupdate { url }, then GET the same address until finished and success are true.
//              That only installs the files. The new version runs after a restart, which the page sends itself.
// - restart:   POST /rest/system/config { reboot_event: "force", reboot_action: "exit" }: calls drop and the PBX program
//              ends; the service manager starts it again.
// Whether it really restarted is read from the uptime in /rest/system/status, because it can be back within seconds.
export const VERSIONS_URL = "https://cdn.vodia.net/builds/pbx/versions.json";
export const RESTART_NOW = Object.freeze({ reboot_event: "force", reboot_action: "exit" });
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

// Only Vodia's own download addresses are ever handed to the PBX.
export function trustedBuildUrl(value) {
  try { const u = new URL(value); return u.protocol === "https:" && !u.port && !u.username && !u.search && ["cdn.vodia.net", "portal.vodia.com"].includes(u.hostname) && /^\/(?:builds|downloads)\/pbx\/version-[\w.-]+\.xml$/.test(u.pathname) ? u.href : null; } catch { return null; }
}
export function readVersions(list) {
  return (Array.isArray(list) ? list : []).map((v) => ({ name: String(v?.name || ""), url: trustedBuildUrl(v?.url), date: String(v?.date || "").slice(0, 30) || null, notes: /^https:\/\/doc\.vodia\.com\//.test(v?.notes) ? v.notes : null })).filter((v) => /^\d+(?:\.\d+){1,3}$/.test(v.name) && v.url);
}
export async function publishedVersions() {
  try { const res = await fetch(VERSIONS_URL, { signal: AbortSignal.timeout(8000) }); return res.ok ? readVersions(await res.json()) : []; } catch { return []; }
}
const numbers = (v) => (/^\s*(\d+(?:\.\d+)*)/.exec(String(v || ""))?.[1] || "").split(".").filter(Boolean).map(Number);
export function compareVersions(a, b) {
  const x = numbers(a), y = numbers(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) - (y[i] || 0);
  return 0;
}
export const sameVersion = (a, b) => numbers(a).length > 0 && compareVersions(a, b) === 0;

// Waits for the PBX's own word that the files are installed. One slow or lost answer is normal while it unpacks.
export async function followUpdate(read, { maxMs = 15 * 60_000, everyMs = 4000 } = {}) {
  const end = Date.now() + maxMs; let last = null;
  while (Date.now() < end) {
    try { last = await read(); if (last?.finished) return last; } catch {}
    await sleep(everyMs);
  }
  return last;
}

// Sends the restart once and proves it from the uptime.
export async function restartNow({ send, status, maxMs = 5 * 60_000, everyMs = 2000 }) {
  const before = Number((await status()).uptime), asked = Date.now();
  if (!Number.isFinite(before)) throw new Error("The PBX does not say how long it has been running, so a restart could not be checked. Nothing was sent.");
  try { await send(); } catch (error) {
    // The PBX can end before it answers. A clear refusal is an error; a lost connection is checked below.
    if (/returned HTTP \d/.test(String(error?.message))) throw error;
  }
  let goneAt = null;
  while (Date.now() - asked < maxMs) {
    let now = null;
    try { now = await status(); } catch { goneAt ??= Date.now(); }
    if (now) {
      const up = Number(now.uptime), passed = (Date.now() - asked) / 1000;
      if (Number.isFinite(up) && up < before + passed - 5 && up <= passed + 2) return { restarted: true, back: true, tookSeconds: Math.round(passed), status: now };
    }
    await sleep(everyMs);
  }
  return { restarted: Boolean(goneAt), back: false };
}
