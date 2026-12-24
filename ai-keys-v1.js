// AI provider keys for voice agents (OpenAI, Google Gemini, xAI Grok).
// They are typed on the setup page, kept in this server's database, and put into a voice agent's
// script only at the moment an approved change is sent to the PBX. They never go to the AI app.
let db = null;

export const AI_PROVIDERS = {
  openai: { label: "OpenAI", pattern: /^sk-[A-Za-z0-9_-]{20,}$/, hint: "Starts with sk-" },
  gemini: { label: "Google Gemini", pattern: /^AIza[0-9A-Za-z_-]{30,}$/, hint: "Starts with AIza" },
  grok: { label: "xAI Grok", pattern: /^xai-[A-Za-z0-9_-]{20,}$/, hint: "Starts with xai-" },
};

export function setAiKeyStore(database) {
  db = database;
  db.exec("CREATE TABLE IF NOT EXISTS mcp_settings (name TEXT PRIMARY KEY, value TEXT NOT NULL, changed_at INTEGER NOT NULL, changed_by TEXT NOT NULL)");
}

// A key can be saved for one tenant (a customer with their own OpenAI account). Without one, the shared key is used.
const cleanTenant = (tenant) => String(tenant || "").trim().toLowerCase();
const slot = (provider, tenant) => `ai-key:${provider}${cleanTenant(tenant) ? `@${cleanTenant(tenant)}` : ""}`;
const row = (provider, tenant = "") => {
  if (!db) return null;
  const found = db.prepare("SELECT value,changed_at,changed_by FROM mcp_settings WHERE name=?").get(slot(provider, tenant));
  if (!found) return null;
  try { return { ...JSON.parse(found.value), changedAt: found.changed_at, changedBy: found.changed_by }; } catch { return null; }
};

export function aiKeyStatus(tenant = "") {
  return Object.fromEntries(Object.entries(AI_PROVIDERS).map(([id, info]) => {
    const own = cleanTenant(tenant) ? row(id, tenant) : null, saved = own?.key ? own : row(id);
    return [id, { label: info.label, hint: info.hint, saved: Boolean(saved?.key), ...(own?.key ? { forTenant: true } : {}), ...(saved?.key ? { endsWith: saved.key.slice(-4), changedAt: saved.changedAt, changedBy: saved.changedBy } : {}) }];
  }));
}

export function getAiKey(provider, tenant = "") { return (cleanTenant(tenant) && row(provider, tenant)?.key) || row(provider)?.key || null; }
export const hasOwnAiKey = (provider, tenant) => Boolean(cleanTenant(tenant) && row(provider, tenant)?.key);

// The tenants with their own key, for the setup page.
export function tenantAiKeys() {
  if (!db) return [];
  return db.prepare("SELECT name FROM mcp_settings WHERE name LIKE 'ai-key:%@%' ORDER BY name").all().map(({ name }) => {
    const [, provider, tenant] = /^ai-key:([a-z]+)@(.+)$/.exec(name) || [], saved = provider && AI_PROVIDERS[provider] ? row(provider, tenant) : null;
    return saved?.key ? { provider, tenant, endsWith: saved.key.slice(-4), changedAt: saved.changedAt, changedBy: saved.changedBy } : null;
  }).filter(Boolean);
}

export function saveAiKey(provider, key, by, tenant = "") {
  const info = AI_PROVIDERS[provider];
  if (!info) throw Object.assign(new Error("Unknown AI provider."), { status: 422 });
  const clean = String(key || "").trim();
  if (!info.pattern.test(clean)) throw Object.assign(new Error(`That doesn't look like a ${info.label} key (${info.hint}).`), { status: 422 });
  if (cleanTenant(tenant) && !/^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/.test(cleanTenant(tenant))) throw Object.assign(new Error("Type the tenant's name, such as customer.example.com, without https://."), { status: 422 });
  if (!db) throw new Error("The key store is not ready.");
  db.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES (?,?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,changed_at=excluded.changed_at,changed_by=excluded.changed_by")
    .run(slot(provider, tenant), JSON.stringify({ key: clean }), Date.now(), String(by || "setup page"));
  return aiKeyStatus(tenant)[provider];
}

export function removeAiKey(provider, tenant = "") {
  if (!AI_PROVIDERS[provider]) throw Object.assign(new Error("Unknown AI provider."), { status: 422 });
  db?.prepare("DELETE FROM mcp_settings WHERE name=?").run(slot(provider, tenant));
  return aiKeyStatus(tenant)[provider];
}
