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

const row = (provider) => {
  if (!db) return null;
  const found = db.prepare("SELECT value,changed_at,changed_by FROM mcp_settings WHERE name=?").get(`ai-key:${provider}`);
  if (!found) return null;
  try { return { ...JSON.parse(found.value), changedAt: found.changed_at, changedBy: found.changed_by }; } catch { return null; }
};

export function aiKeyStatus() {
  return Object.fromEntries(Object.entries(AI_PROVIDERS).map(([id, info]) => {
    const saved = row(id);
    return [id, { label: info.label, hint: info.hint, saved: Boolean(saved?.key), ...(saved?.key ? { endsWith: saved.key.slice(-4), changedAt: saved.changedAt, changedBy: saved.changedBy } : {}) }];
  }));
}

export function getAiKey(provider) { return row(provider)?.key || null; }

export function saveAiKey(provider, key, by) {
  const info = AI_PROVIDERS[provider];
  if (!info) throw Object.assign(new Error("Unknown AI provider."), { status: 422 });
  const clean = String(key || "").trim();
  if (!info.pattern.test(clean)) throw Object.assign(new Error(`That doesn't look like a ${info.label} key (${info.hint}).`), { status: 422 });
  if (!db) throw new Error("The key store is not ready.");
  db.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES (?,?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,changed_at=excluded.changed_at,changed_by=excluded.changed_by")
    .run(`ai-key:${provider}`, JSON.stringify({ key: clean }), Date.now(), String(by || "setup page"));
  return aiKeyStatus()[provider];
}

export function removeAiKey(provider) {
  if (!AI_PROVIDERS[provider]) throw Object.assign(new Error("Unknown AI provider."), { status: 422 });
  db?.prepare("DELETE FROM mcp_settings WHERE name=?").run(`ai-key:${provider}`);
  return aiKeyStatus()[provider];
}
