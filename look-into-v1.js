// Looks into a problem before the administrator hears about it, so the alert says what is likely wrong and what to do
// first. It only reads, and it has a few seconds: an alert that comes late is worse than one that knows less.
//
// It also knows what is normal. A phone that drops for a minute at the same time every night is restarting. That is kept
// in the outage history, and the administrator only hears about it when the phone does not come back as it always did.
import { readRegistrationHistory } from "./diagnose-v1.js";

const MIN = 60_000, DAY = 86400;
const clean = (value, max = 120) => String(value ?? "").replace(/[\u0000-\u001f\u007f<>`]+/g, " ").replace(/\s+/g, " ").trim().slice(0, max);
const rowsOf = (data) => Array.isArray(data) ? data : Array.isArray(data?.data) ? data.data : data && typeof data === "object" ? Object.values(data) : [];
const where = (adr) => { const found = /^(\w+):\[?([0-9a-f.:]+?)\]?:(\d+)$/i.exec(String(adr || "")); return found ? { transport: found[1].toLowerCase(), ip: found[2] } : null; };
const phones = (rows) => rowsOf(rows).filter((row) => row?.user && row.adr && !row.event);
const list = (items, most = 3) => items.slice(0, most).join(", ") + (items.length > most ? ` and ${items.length - most} more` : "");

// Is the drop going on now the one it has every night? Judged by the drops before it: same time of day, at least three
// days, short, always back, and still happening in the last days.
export function usualDrop(rows, now = Date.now()) {
  const at = now / 1000, all = readRegistrationHistory(rows, at), open = all.drops.filter((drop) => !drop.back && !drop.browser && at - drop.at < 1800).at(-1);
  if (!open) return null;
  const { nightly } = readRegistrationHistory((rows || []).filter((row) => row?.time < open.at), at); if (!nightly?.short) return null;
  const apart = (((open.at - nightly.at) % DAY) + DAY) % DAY; if (Math.min(apart, DAY - apart) > 600 || open.at - Math.max(...nightly.drops.map((drop) => drop.at)) > 3 * DAY) return null;
  return { nights: nightly.nights, longest: nightly.longest };
}

async function phoneCause(event, { readPbx, blocked, now }) {
  const ext = String(event.account || (event.id.split(":")[2] || "").split("|")[0]), domain = event.domain;
  const [history, registered] = await Promise.all([readPbx("get_rest_user_account_reghist", { pathParams: { account: `${ext}@${domain}` } }).catch(() => null), readPbx("get_rest_domain_domain_registrations", { pathParams: { domain } }).catch(() => null)]);
  const web = (row) => /;wrtc=true\b/i.test(String(row?.contact || "")), fromWeb = /\|(?:Chrome|Firefox|Safari|Edge?|Opera)\//i.test(event.id); // an extension can have a desk phone and a browser
  const rows = rowsOf(history).filter((row) => row?.time && web(row) === fromWeb).sort((a, b) => a.time - b.time), last = rows.filter((row) => row.registered === false).at(-1) || rows.at(-1), at = where(last?.adr), here = phones(registered);
  if (fromWeb) return { cause: "This was the user portal in a web browser. It signs off when the tab is closed or the computer sleeps.", next: "Nothing to do, unless the user says it dropped.", sure: "likely" };
  const usual = usualDrop(rows, now()); if (usual) return { usual, cause: `It restarts at this time every night (${usual.nights} nights so far) and was always back within ${Math.max(1, Math.ceil(usual.longest / 60))} min.`, next: "", sure: "sure" };
  const block = at && blocked(at.ip); if (block) return { cause: `The PBX is blocking its address ${at.ip} (${clean(block.reason, 60)}), so nothing at that place can sign in.`, next: "Find what keeps trying a wrong password there, then allow the address.", sure: "sure" };
  const other = here.filter((row) => String(row.user) === ext).length; if (other) return { cause: `Extension ${ext} still has ${other === 1 ? "another device" : `${other} other devices`} signed in, so it can still be reached.`, next: "Check the power and network cable of this one.", sure: "sure" };
  const drops = readRegistrationHistory(rows, now() / 1000).drops.filter((drop) => !drop.browser && now() / 1000 - drop.at < 7 * DAY).length, often = drops >= 4 ? ` It dropped ${drops} times in the last 7 days.` : "";
  if (!at || !registered) return { cause: `Not clear yet.${often}`, next: "Check the phone's power and network.", sure: "unclear" };
  const near = [...new Set(here.filter((row) => where(row.adr)?.ip === at.ip).map((row) => String(row.user)))];
  if (near.length) return { cause: `The internet there works: ${near.length === 1 ? `extension ${near[0]} is` : `${near.length} other phones are`} online from the same place. So it is this phone, its cable or its power.${often}`, next: "Ask someone there to check the phone's screen and cable.", sure: "likely" };
  return { cause: `It was the only phone at ${at.ip}, so it is the phone or the internet there.${often}`, next: "Ask if the internet works there, then restart the phone.", sure: "unclear" };
}

async function groupCause(event, { readPbx, blocked }) {
  const domain = event.domain, names = (event.extensions || []).slice(0, 25), registered = phones(await readPbx("get_rest_domain_domain_registrations", { pathParams: { domain } }));
  const last = (await Promise.all(names.map(async (ext) => { try { const row = rowsOf(await readPbx("get_rest_user_account_reghist", { pathParams: { account: `${ext}@${domain}` } })).filter((item) => item?.time).sort((a, b) => a.time - b.time).at(-1); return where(row?.adr); } catch { return null; } }))).filter(Boolean);
  const places = new Map(); for (const at of last) places.set(at.ip, (places.get(at.ip) || 0) + 1);
  const shut = [...places.keys()].find((ip) => blocked(ip)); if (shut) return { cause: `The PBX is blocking ${shut}, the address of ${places.get(shut)} of these phones.`, next: "Find what keeps trying a wrong password there, then allow the address.", sure: "sure" };
  if (!registered.length) return { cause: "No phone of this tenant is signed in any more.", next: "Check the tenant's address (DNS) and its certificate first, then the internet at the customer.", sure: "likely" };
  if (last.length >= 2 && places.size === 1) { const ip = [...places.keys()][0], left = registered.filter((row) => where(row.adr)?.ip === ip).length; return left ? { cause: `All were at one place (${ip}), where ${left} other device${left === 1 ? " is" : "s are"} still online. So part of that network is down.`, next: "Ask there about a network switch or a power cut in one area.", sure: "likely" } : { cause: `All were at one place (${ip}) and nothing there is online now. The internet or the power there is down.`, next: "Call the customer or their internet provider.", sure: "likely" }; }
  if (places.size > 1) { const tls = last.every((at) => at.transport === "tls") && registered.some((row) => where(row.adr)?.transport !== "tls"); return tls ? { cause: `They are at ${places.size} places and all connect with TLS, while phones without TLS are fine.`, next: "Check the tenant's certificate.", sure: "likely" } : { cause: `They are at ${places.size} different places, so it is not one customer's internet.`, next: "Look at the PBX and its network first.", sure: "likely" }; }
  return { cause: "Not clear yet.", next: "Ask the customer if their internet works.", sure: "unclear" };
}

async function trunkCause(event, { readPbx }) {
  const trunks = rowsOf(await readPbx("get_rest_domain_domain_domain_trunks", { pathParams: { domain: event.domain } })).filter((row) => String(row?.disabled ?? "") !== "true" && /^(register|options)$/i.test(String(row?.type ?? "")));
  const mine = trunks.find((row) => String(row.name) === String(event.account)), code = Number((/^(\d{3})\b/.exec(String(mine?.status1 ?? event.detail?.replace(/^Status: /, "") ?? "")) || [])[1]) || 0;
  const others = trunks.filter((row) => row !== mine), down = others.filter((row) => !/^2\d\d\b/.test(String(row.status1 ?? "").trim()));
  const silent = !code || code === 408 || code === 480 || code === 504;
  if (silent && others.length && down.length === others.length) return { cause: "All trunks of this tenant are down together, so it is not one provider.", next: "Check the PBX's own internet, DNS and firewall.", sure: "likely" };
  if (silent) return { cause: `The provider does not answer${others.length ? `, while ${others.length === 1 ? "the other trunk is" : "the other trunks are"} fine` : ""}.`, next: "Check the provider's status page. If it is fine, check the trunk's address and your firewall.", sure: "likely" };
  if ([401, 403, 407].includes(code)) return { cause: `The provider refuses the login (${code}).`, next: "Check the trunk's username and password, and if the account is paid and allows this PBX's address.", sure: "likely" };
  if (code === 404) return { cause: "The provider does not know this account (404).", next: "Check the trunk's username and domain.", sure: "likely" };
  if (code >= 500) return { cause: `The provider has a problem of its own (${code}).`, next: "Check their status page, and use another trunk until it is over.", sure: "likely" };
  return { cause: `The provider answered ${code}.`, next: "Look at the trunk's SIP log.", sure: "unclear" };
}

// deep(domain, extension) is the full sound check of "Find a problem". It is only used for bad-sounding calls.
async function soundCause(event, { deep }) {
  const ext = /^extension (\S+)/i.exec(event.title.replace(/^Poor call quality on /, ""))?.[1]; if (!ext || !deep) return null;
  const found = await deep(event.domain, ext); return found?.headline ? { cause: clean(found.headline, 200), next: clean(found.sound?.steps?.[0] || "", 160), sure: found.confidence || "" } : null;
}
const LOOKS = { phone: phoneCause, phones: groupCause, trunk: trunkCause, quality: soundCause };
export async function lookInto(event, tools) {
  const look = LOOKS[event?.kind]; if (!look) return null;
  // Right after a restart everything has to sign in again. That explains it, and needs nothing.
  const up = event.kind === "quality" ? NaN : Number((await tools.readPbx("get_rest_system_status", {}).catch(() => null))?.uptime ?? NaN);
  if (up >= 0 && up < 900) return { cause: `The PBX restarted ${Math.max(1, Math.round(up / 60))} min ago, and phones and trunks are signing in again.`, next: "Wait a few minutes. You hear when it is back.", sure: "likely" };
  return look(event, { blocked: () => null, now: () => Date.now(), ...tools });
}

// Stands between the watch and the alerts. Events about one thing keep their order.
export function createLookInto({ readPbx, blocked = () => null, deep = null, send, note = () => {}, mustStayUp = () => false, onHeld = () => {}, audit = () => {}, now = () => Date.now(), budgetMs = Number(process.env.VODIA_LOOK_MS) || 12_000 }) {
  const lines = new Map(), held = new Map();
  const within = (work) => { let timer; return Promise.race([work, new Promise((done) => { timer = setTimeout(done, budgetMs, null); })]).finally(() => clearTimeout(timer)); };
  async function handle(event) {
    if (event.type !== "trouble") {
      const waiting = held.get(event.id); if (waiting) { clearTimeout(waiting); held.delete(event.id); if (event.type === "recovered") return; }
      return send(event);
    }
    let found = null; try { found = await within(lookInto(event, { readPbx, blocked, deep, now })); } catch (error) { audit("look_into_failed", { title: event.title, domain: event.domain, reason: clean(error?.message, 160) }); }
    if (!found) return send(event);
    note(event.id, { cause: found.cause, next: found.next, sure: found.sure });
    if (found.usual && !mustStayUp(event.domain, String(event.account || ""))) {
      // Twice as long as it ever took, and at least three minutes. Then it is news after all.
      const wait = Math.max(3 * MIN, found.usual.longest * 2000), timer = setTimeout(() => { held.delete(event.id); const late = { cause: `It did not come back from its usual nightly restart. It was always back within ${Math.max(1, Math.ceil(found.usual.longest / 60))} min.`, next: "Check the phone's power and network.", sure: "sure" }; note(event.id, late); send({ ...event, detail: `${late.cause} ${late.next}` }); }, wait);
      timer.unref?.(); held.set(event.id, timer); onHeld(event, found); audit("alert_held", { title: event.title, domain: event.domain, why: "its usual nightly restart" }); return;
    }
    return send({ ...event, detail: [found.cause, found.next].filter(Boolean).join(" ") });
  }
  return {
    handle(event) { const before = lines.get(event.id) || Promise.resolve(), work = before.then(() => handle(event)).catch((error) => audit("alert_not_sent", { title: event.title, reason: clean(error?.message, 160) })); lines.set(event.id, work); work.finally(() => { if (lines.get(event.id) === work) lines.delete(event.id); }); return work; },
    heldNow: () => [...held.keys()], stop() { for (const timer of held.values()) clearTimeout(timer); held.clear(); },
  };
}
