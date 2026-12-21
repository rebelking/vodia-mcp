// Snapshots: a copy of accounts' settings kept on this server, encrypted, so a delete can be undone.
// Taken by hand (take_snapshot) or on their own right before every account delete.
// Kept VODIA_SNAPSHOT_DAYS days (7 by default). Passwords are inside, so the files are encrypted
// with a key only this server has, and nothing secret is ever returned to an AI app.
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

// Next to the database unless set: /var/lib/vodia-mcp/snapshots on a normal install.
const DIR = () => String(process.env.VODIA_SNAPSHOT_DIR || join(dirname(String(process.env.DB_PATH || "/var/lib/vodia-mcp/auth.db")), "snapshots"));
export const keepDays = () => { const days = Number(process.env.VODIA_SNAPSHOT_DAYS || 7); return Number.isFinite(days) && days > 0 ? Math.min(days, 365) : 7; };
export const snapshotsBeforeDelete = () => !/^(0|false|off|no)$/i.test(String(process.env.VODIA_SNAPSHOT_BEFORE_DELETE ?? "on"));
const MAX_ACCOUNTS = 5000;
const ID = /^snap-\d{8}-\d{6}-[a-f0-9]{6}$/;

function dir() { const where = DIR(); mkdirSync(where, { recursive: true, mode: 0o700 }); return where; }
function key() {
  const path = join(dir(), "snapshots.key");
  if (!existsSync(path)) writeFileSync(path, randomBytes(32), { mode: 0o600, flag: "wx" });
  chmodSync(path, 0o600);
  return readFileSync(path);
}
const lock = (text) => {
  const iv = randomBytes(12), cipher = createCipheriv("aes-256-gcm", key(), iv);
  const data = Buffer.concat([cipher.update(text, "utf8"), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), data]);
};
const unlock = (buffer) => {
  const decipher = createDecipheriv("aes-256-gcm", key(), buffer.subarray(0, 12));
  decipher.setAuthTag(buffer.subarray(12, 28));
  return Buffer.concat([decipher.update(buffer.subarray(28)), decipher.final()]).toString("utf8");
};
const stamp = (date) => date.toISOString().replace(/[-:]/g, "").replace("T", "-").slice(0, 15);
export const validId = (id) => ID.test(String(id || ""));

// Who an account is, by number, from the tenant's account list: the PBX needs the type to create it again.
// When the list decides what is saved, a list that cannot be read must stop the snapshot, not leave it empty.
async function typesOf(callOperation, tenant, required) {
  const types = new Map();
  try {
    const list = (await callOperation("get_rest_domain_domain_users", { pathParams: { domain: tenant } })).data;
    const rows = Array.isArray(list) ? list : list && typeof list === "object" ? Object.values(list) : [];
    for (const row of rows) if (row?.name) types.set(String(row.name), String(row.usertype || "extensions"));
  } catch (error) {
    if (required) throw new Error(`Could not read the account list of ${tenant} for the snapshot: ${String(error?.message || error).slice(0, 200)}`);
  }
  return types;
}
const AT_ONCE = 6;
async function inTurns(items, work) {
  const out = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(AT_ONCE, items.length) }, async () => { while (next < items.length) { const at = next++; out[at] = await work(items[at]); } }));
  return out;
}

// Reads every account and writes one encrypted file. callOperation must return settings unredacted,
// so the passwords come back on restore and phones do not need provisioning again.
export async function takeSnapshot({ callOperation, tenants, trigger, reason = "", by = "", accountsOf = null, allowEmpty = false }) {
  if (!tenants?.length) throw new Error("There is no tenant to save. No snapshot was taken.");
  const at = new Date(), id = `snap-${stamp(at)}-${randomBytes(3).toString("hex")}`;
  const body = { id, at: at.toISOString(), trigger, reason, by, tenants: [] };
  let total = 0;
  for (const tenant of tenants) {
    const chosen = accountsOf?.[tenant];
    const types = await typesOf(callOperation, tenant, !chosen);
    const numbers = chosen || [...types.keys()];
    total += numbers.length;
    if (total > MAX_ACCOUNTS) throw new Error(`A snapshot holds at most ${MAX_ACCOUNTS} accounts. Take it per tenant.`);
    const missing = [];
    const accounts = (await inTurns(numbers, async (account) => {
      try {
        const settings = (await callOperation("get_rest_domain_domain_user_settings_ext", { pathParams: { domain: tenant, ext: account } })).data;
        return { account: String(account), type: types.get(String(account)) || "extensions", settings };
      } catch (error) {
        if (/HTTP 404/.test(String(error?.message || error))) { missing.push(String(account)); return null; }
        throw new Error(`Could not read account ${account} on ${tenant} for the snapshot: ${String(error?.message || error).slice(0, 200)}`);
      }
    })).filter(Boolean);
    body.tenants.push({ tenant, accounts, missing });
  }
  if (!allowEmpty && !body.tenants.some((item) => item.accounts.length)) throw new Error("No account could be read, so the snapshot would be empty. No snapshot was taken.");
  const file = lock(JSON.stringify(body));
  writeFileSync(join(dir(), `${id}.snap`), file, { mode: 0o600 });
  const meta = summary(body, file.length);
  writeFileSync(join(dir(), `${id}.json`), JSON.stringify(meta), { mode: 0o600 });
  prune();
  return meta;
}

// What may be shown anywhere: no settings, no secrets.
function summary(body, bytes) {
  return {
    id: body.id, at: body.at, trigger: body.trigger, reason: body.reason, by: body.by,
    tenants: body.tenants.map((item) => ({ tenant: item.tenant, accounts: item.accounts.map((row) => row.account), count: item.accounts.length })),
    count: body.tenants.reduce((sum, item) => sum + item.accounts.length, 0), bytes,
    keptUntil: new Date(Date.parse(body.at) + keepDays() * 86_400_000).toISOString(),
  };
}

export function prune() {
  const cutoff = Date.now() - keepDays() * 86_400_000;
  for (const meta of listSnapshots({ all: true })) if (Date.parse(meta.at) < cutoff) removeSnapshot(meta.id);
}
export function listSnapshots({ all = false } = {}) {
  let names;
  try { names = readdirSync(DIR()).filter((name) => name.endsWith(".json")); } catch { return []; }
  const rows = [];
  for (const name of names) { try { rows.push(JSON.parse(readFileSync(join(DIR(), name), "utf8"))); } catch {} }
  rows.sort((a, b) => String(b.at).localeCompare(String(a.at)));
  return all ? rows : rows.filter((row) => Date.parse(row.at) >= Date.now() - keepDays() * 86_400_000);
}
export function snapshotMeta(id) {
  if (!validId(id)) return null;
  try { return JSON.parse(readFileSync(join(DIR(), `${id}.json`), "utf8")); } catch { return null; }
}
export function readSnapshot(id) {
  if (!validId(id)) throw new Error("That is not a snapshot id.");
  const path = join(DIR(), `${id}.snap`);
  if (!existsSync(path)) throw new Error(`Snapshot ${id} was not found. It may have passed its ${keepDays()}-day keep time.`);
  return JSON.parse(unlock(readFileSync(path)));
}
export function removeSnapshot(id) {
  if (!validId(id)) return false;
  let gone = false;
  for (const ending of [".snap", ".json"]) { const path = join(DIR(), id + ending); if (existsSync(path)) { rmSync(path); gone = true; } }
  return gone;
}
export function snapshotSpace() {
  let bytes = 0;
  try { for (const name of readdirSync(DIR())) if (name.endsWith(".snap")) bytes += statSync(join(DIR(), name)).size; } catch {}
  return bytes;
}

// Fields the PBX fills in itself or that describe live state. Sending them back would fail or confuse it.
const LIVE = /^(?:active_calls|reg_.*|registrations?|status|avail|presence|last_.*|mwi.*|calls?|cdrs?|history)$/i;
export const restorable = (settings) => Object.fromEntries(Object.entries(settings || {}).filter(([name, value]) => !LIVE.test(name) && value !== undefined && (typeof value !== "object" || (name === "alias" && Array.isArray(value)))));
