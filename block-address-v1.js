// Blocking an address on the PBX's access list, and taking a block off again. For strangers only.
//
// An address is refused when anything of this PBX uses it: a signed-in phone, app or browser, a trunk, somebody who signed
// in to the web pages, an address allowed by hand, this server, the PBX itself or a private network. That is read from the
// PBX itself, every tenant, when the block is planned and again right before it is made. When one of those reads fails
// nothing is blocked: "not seen" must never mean "could not look".
//
// Afterwards the list is read back. The entry has to be there and has to be a block. If the PBX made it an allowed
// address instead, it is taken off at once.
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { NotApproved } from "./approvals.js";
import { addressOf, inRange, isPrivate } from "./geo-v1.js";

export const MAX_AT_ONCE = 20;
export class BlockProblem extends Error {}
const MARK = "Blocked with Vodia MCP";
const clean = (value, max = 120) => String(value ?? "").replace(/[\p{Cc}\p{Cf}<>`;]+/gu, " ").replace(/\s+/g, " ").trim().slice(0, max);
const rowsOf = (data) => Array.isArray(data) ? data : Array.isArray(data?.data) ? data.data : data && typeof data === "object" ? Object.values(data).filter((row) => row && typeof row === "object") : null;
const yes = (value) => String(value) === "true";
const list = (items, max = 3) => items.length > max ? `${items.slice(0, max).join(", ")} and ${items.length - max} more` : items.join(", ");

// One public IPv4 address. The PBX's access list call takes no IPv6, and a whole range could hold a customer.
export function readTarget(value) {
  const text = String(value ?? "").trim();
  if (/\/\d+$/.test(text) && !/\/32$/.test(text)) throw new BlockProblem(`${clean(text, 50)} is a range. Only single addresses can be blocked here, because a range can hold a customer.`);
  const ip = addressOf(text.replace(/\/32$/, ""));
  if (!ip) throw new BlockProblem(`"${clean(text, 50)}" is not an IP address.`);
  if (isIP(ip) !== 4) throw new BlockProblem(`${ip} is an IPv6 address. The PBX takes only IPv4 addresses on this list.`);
  const first = Number(ip.split(".")[0]);
  if (isPrivate(ip) || first >= 224) throw new BlockProblem(`${ip} is a private or special address. Blocking it could lock out a whole office.`);
  return ip;
}
const targets = (values) => {
  const all = [...new Set((Array.isArray(values) ? values : [values]).map(readTarget))];
  if (!all.length) throw new BlockProblem("Say which address to block.");
  if (all.length > MAX_AT_ONCE) throw new BlockProblem(`At most ${MAX_AT_ONCE} addresses at a time.`);
  return all;
};

// read(operationId, params) gives the PBX's answer. writes: { add(body), remove(id) }. usedBy(ip): what the security watch
// remembers, such as a phone that signed in from there last week and is switched off now.
export function createBlocker({ read, writes, usedBy = () => "", hosts = [], resolve = async (name) => (await lookup(name, { all: true })).map((row) => row.address) }) {
  const need = async (what, work) => {
    let rows = null; try { rows = rowsOf(await work()); } catch {}
    if (!rows) throw new BlockProblem(`Nothing was blocked: the PBX did not give ${what}, so it can't be checked who uses the address. Try again in a minute.`);
    return rows;
  };
  const accessNow = async () => (await need("its access list", () => read("get_rest_system_access", {}))).map((row) => ({ id: row.id, ip: addressOf(row.adr), mask: Number(row.mask ?? 32), type: String(row.type || "").toLowerCase(), on: yes(row.enabled), comment: clean(row.comment) })).filter((row) => row.ip);
  const blockOf = (access, ip) => access.find((row) => row.type === "manual" && !row.on && inRange(ip, row.ip, row.mask));

  // Everything the PBX has in use right now, as a question: who uses this address?
  async function usage() {
    const [access, domains, logins] = await Promise.all([accessNow(), need("its tenants", () => read("get_rest_system_domains", {})), need("its sign-in history", () => read("get_rest_system_weblogin", { queryParams: { page: 1, size: 100 } }))]);
    const names = domains.map((row) => row?.name).filter(Boolean); if (!names.length) throw new BlockProblem("Nothing was blocked: the PBX gave no tenants, so it can't be checked who uses the address.");
    const devices = [];
    for (let i = 0; i < names.length; i += 8) await Promise.all(names.slice(i, i + 8).map(async (domain) => { for (const row of await need(`the phones of ${clean(domain)}`, () => read("get_rest_domain_domain_registrations", { pathParams: { domain } }))) if (row?.adr && !row.event) devices.push({ ip: addressOf(row.adr), text: `extension ${clean(row.user, 40)} on ${clean(domain)}` }); }));
    const own = new Set(); for (const host of hosts) { if (isIP(host)) own.add(host); else for (const ip of await resolve(host).catch(() => [])) own.add(addressOf(ip)); }
    return { access, who(ip) {
      const phones = [...new Set(devices.filter((row) => row.ip === ip).map((row) => row.text))], on = access.filter((row) => row.on && inRange(ip, row.ip, row.mask));
      const trunks = [...new Set(on.filter((row) => /^Trunk\b/i.test(row.comment)).map((row) => row.comment.replace(/^Trunk\s*/i, "")))], people = [...new Set(logins.filter((row) => addressOf(row?.address) === ip && String(row.success) !== "false").map((row) => `${clean(row.account, 60) || "unknown"}${row.domain ? `@${clean(row.domain)}` : ""}`))];
      const other = on.filter((row) => !/^Trunk\b/i.test(row.comment) && row.type !== "manual").map((row) => row.comment || "a connection the PBX allows");
      const parts = [phones.length && list(phones), trunks.length && `trunk ${list(trunks)}`, people.length && `web sign-in ${list(people)}`, on.some((row) => row.type === "manual") && "an address allowed by hand", !phones.length && other.length && list([...new Set(other)]), own.has(ip) && "the PBX or this Vodia MCP server"].filter(Boolean);
      return parts.length ? parts.join("; ") : clean(usedBy(ip), 300);
    } };
  }
  const sort = (ips, { access, who }) => ips.map((ip) => { const used = who(ip), has = blockOf(access, ip); return used ? { ip, state: "used", why: used } : has ? { ip, state: "already", why: has.comment || "blocked by hand" } : { ip, state: "free" }; });

  return {
    // Changes nothing: which of these can be blocked, and why not.
    async check(values) { const ips = targets(values); return sort(ips, await usage()); },
    async block(values, reason = "") {
      const now = await usage(), out = sort(targets(values), now);
      for (const item of out.filter((row) => row.state === "free")) {
        const before = new Set(now.access.filter((row) => row.type === "manual").map((row) => String(row.id)));
        let problem = ""; try { await writes.add({ ip: item.ip, netmask: "32", type: "false", comment: clean(`${MARK}${reason ? `: ${reason}` : ""}`, 100) }); } catch (error) { if (error instanceof NotApproved) throw error; problem = clean(error?.message, 160); }
        let after; try { after = await accessNow(); } catch { Object.assign(item, { state: "unsure", why: "the PBX did not show its access list afterwards. Look at Settings, Security, Access on the PBX" }); continue; }
        const made = after.filter((row) => row.type === "manual" && row.ip === item.ip && !before.has(String(row.id)));
        if (made.some((row) => !row.on) && !made.some((row) => row.on)) { item.state = "blocked"; continue; }
        const wrong = made.filter((row) => row.on);
        if (!wrong.length) { Object.assign(item, { state: "failed", why: problem || "the PBX did not put it on the list" }); continue; }
        for (const row of wrong) { try { await writes.remove(row.id); } catch {} }
        let gone = false; try { gone = !(await accessNow()).some((row) => row.type === "manual" && row.ip === item.ip && row.on); } catch {}
        Object.assign(item, { state: "failed", why: gone ? "the PBX saved it as an allowed address, so it was taken off again" : "the PBX saved it as an ALLOWED address and it could not be taken off. Remove it now on the PBX, under Settings, Security, Access" });
        break; // the others would go the same way
      }
      return out.map((row) => row.state === "free" ? { ...row, state: "failed", why: "not tried, because the one before it went wrong" } : row);
    },
    // Only a block of exactly this address, set by hand. An allowed address, a range and the PBX's own short blocks stay.
    async findBlock(value) {
      const ip = readTarget(value), access = await accessNow(), exact = access.filter((row) => row.type === "manual" && !row.on && row.ip === ip && row.mask >= 32);
      if (exact.length) return { ip, ids: exact.map((row) => row.id), comment: exact[0].comment };
      const wide = blockOf(access, ip), short = access.find((row) => row.type !== "manual" && !row.on && inRange(ip, row.ip, row.mask));
      throw new BlockProblem(wide ? `${ip} is inside a blocked range (${wide.ip}/${wide.mask}). Change that on the PBX, under Settings, Security, Access.` : short ? `${ip} is blocked by the PBX itself for a short time. That ends by itself.` : `${ip} is not blocked by hand.`);
    },
    async unblock(value) {
      const { ip, ids } = await this.findBlock(value);
      for (const id of ids) await writes.remove(id);
      if (blockOf(await accessNow(), ip)) throw new BlockProblem(`The PBX did not take the block of ${ip} off. It is still blocked.`);
      return { ip, state: "unblocked" };
    },
  };
}
export const STATE_TEXT = { blocked: "Blocked", used: "Not blocked: in use", already: "Already blocked", failed: "Not blocked", unsure: "Not sure", unblocked: "No longer blocked", free: "Can be blocked" };
