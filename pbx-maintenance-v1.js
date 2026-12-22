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

// ---------- The choices on the PBX's own Restart page (admin/reboot.htm) ----------
// When: no reboot, midnight, when idle, right away, when no phone is registered. What: the PBX process or the server.
// The values behind them are not in Vodia's documentation, so they are read from the page itself and never guessed.
// Without the page only the pair seen in a real capture is offered: right away, PBX process.
const plain = (s) => String(s ?? "").replace(/<[^>]*>/g, "").replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/\s+/g, " ").trim().slice(0, 120);
const attribute = (tag, name) => { const m = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i").exec(tag); return m ? plain(m[1] ?? m[2] ?? m[3]) : null; };
export const RESTART_TYPES = new Set(["exit", "reboot"]);
const PROVEN = { when: [{ value: "force", label: "Disconnect all calls and restart" }], type: [{ value: "exit", label: "End the PBX process" }], fromPage: false };

export function readRestartPage(html) {
  const text = String(html || ""), groups = [];
  for (const m of text.matchAll(/<((?:pbx-)?select)\b[^>]*>([\s\S]*?)<\/\1>/gi)) {
    groups.push([...m[2].matchAll(/<option\b([^>]*)>([\s\S]*?)(?=<\/option>|<option\b|$)/gi)].map((o) => ({ value: attribute(o[1], "value"), label: plain(o[2]) })));
  }
  const labels = {}, radios = {};
  for (const m of text.matchAll(/<label\b([^>]*)>([\s\S]*?)<\/label>/gi)) { const f = attribute(m[1], "for"); if (f) labels[f] = plain(m[2]); }
  for (const m of text.matchAll(/<input\b([^>]*)>/gi)) if (/^radio$/i.test(attribute(m[1], "type") || "")) (radios[attribute(m[1], "name") || "?"] ??= []).push({ value: attribute(m[1], "value"), label: labels[attribute(m[1], "id")] || "" });
  groups.push(...Object.values(radios));
  const clean = (value) => {
    const group = groups.find((g) => g.some((o) => o.value === value)); if (!group) return null;
    const seen = new Set();
    return group.filter((o) => o.value !== null && /^[a-z0-9_-]{0,20}$/i.test(o.value) && !seen.has(o.value) && seen.add(o.value)).map((o) => ({ value: o.value, label: o.label || (o.value === "" ? "No reboot" : o.value) }));
  };
  // The two values from the capture tell which list is which, whatever the lists are called.
  // The page's list of what to restart also holds "Reset to factory default and reboot". That is no restart: it is never
  // offered or accepted here. Only the two known kinds pass, so a new entry in a later version is not let in either.
  const when = clean("force"), type = clean("exit")?.filter((o) => RESTART_TYPES.has(o.value) && !/reset|factory|default|wipe|erase/i.test(o.label));
  return when && type?.length ? { when, type, fromPage: true } : PROVEN;
}
export async function restartChoices({ base, headers }) {
  try {
    const res = await fetch(`${base}/admin/reboot.htm`, { headers: { ...headers, Accept: "text/html" }, redirect: "manual", signal: AbortSignal.timeout(10_000) });
    if (res.status !== 200) { await res.body?.cancel(); return PROVEN; }
    return readRestartPage((await res.text()).slice(0, 2_000_000));
  } catch { return PROVEN; }
}
// What Vodia's documentation says about each choice, matched on the page's own words.
export function restartNote(option) {
  const t = `${option.label} ${option.value}`.toLowerCase();
  if (option.value === "force") return "Right away. Every call in progress is cut off.";
  if (option.value === "") return "Nothing restarts. This also cancels a restart that is waiting.";
  if (/midnight/.test(t)) return "Tonight at midnight, PBX time.";
  if (/regist|phone/.test(t)) return "For high availability: once no phone is registered here any more.";
  if (/idle|no.*calls?\b/.test(t)) return "When there are no calls. The PBX looks every 15 minutes, so it can take 1 to 15 minutes.";
  if (option.value === "exit") return "Only the PBX program restarts. This is the usual choice.";
  if (/server|machine|system/.test(t)) return "The whole machine reboots, with everything else that runs on it.";
  return "";
}

// A restart that waits, or cancelling one: saved, then read back. Never reported as "restarted" without the uptime.
export async function scheduleRestart({ send, readEvent, status, wanted }) {
  const before = Number((await status()).uptime), asked = Date.now();
  await send();
  let now = null; try { now = String((await readEvent()) ?? ""); } catch {}
  if (now === wanted) return { saved: true };
  try { const up = Number((await status()).uptime); if (wanted && Number.isFinite(before) && up < before && up <= (Date.now() - asked) / 1000 + 2) return { saved: true, restarted: true }; } catch {}
  return { saved: false, now };
}
