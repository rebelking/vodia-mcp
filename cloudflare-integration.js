import { requireApproved } from "./approvals.js";
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { deleteProviderConnection, loadProviderConnections } from "./provider-connections-store-v1.js";

const TEST_BASE = String(process.env.VODIA_MCP_CLOUDFLARE_API || "").trim(); // for tests, on this machine only
const API_BASE = /^http:\/\/127\.0\.0\.1:\d+\/client\/v4$/.test(TEST_BASE) ? TEST_BASE : "https://api.cloudflare.com/client/v4";

function cleanDomain(value) {
  const domain = String(value || "").trim().toLowerCase().replace(/\.$/, "");
  if (!domain || domain.length > 253 || !/^[a-z0-9.-]+$/.test(domain) || !domain.includes(".")) {
    throw new Error("Enter a valid DNS zone such as example.com.");
  }
  return domain;
}

function requireSecret() {
  const secret = String(process.env.SESSION_SECRET || "");
  if (secret.length < 24) throw new Error("SESSION_SECRET is required for encrypted integration credentials.");
  return createHash("sha256").update(`vodia-mcp:integrations:${secret}`).digest();
}

function seal(value) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", requireSecret(), iv);
  const encrypted = Buffer.concat([cipher.update(String(value), "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return [iv, tag, encrypted].map((part) => part.toString("base64url")).join(".");
}

function open(value) {
  const [ivText, tagText, cipherText] = String(value || "").split(".");
  if (!ivText || !tagText || !cipherText) throw new Error("Stored Cloudflare credential is invalid.");
  const decipher = createDecipheriv("aes-256-gcm", requireSecret(), Buffer.from(ivText, "base64url"));
  decipher.setAuthTag(Buffer.from(tagText, "base64url"));
  return Buffer.concat([
    decipher.update(Buffer.from(cipherText, "base64url")),
    decipher.final(),
  ]).toString("utf8");
}

function db() {
  const database = new DatabaseSync(String(process.env.DB_PATH || "/var/lib/vodia-mcp/auth.db"));
  database.exec(`
    CREATE TABLE IF NOT EXISTS integrations (
      provider TEXT PRIMARY KEY,
      display_name TEXT NOT NULL,
      config_json TEXT NOT NULL,
      secret_blob TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    )
  `);
  return database;
}

async function cf(path, token, options = {}) {
  const method = String(options.method || "GET").toUpperCase();
  if (method !== "GET") requireApproved();
  const hasBody = options.body !== undefined;
  const response = await fetch(`${API_BASE}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/json",
      ...(hasBody ? { "Content-Type": "application/json" } : {}),
    },
    ...(hasBody ? { body: JSON.stringify(options.body) } : {}),
    signal: AbortSignal.timeout(12000),
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok || body.success === false) {
    const message = body?.errors?.map((item) => item.message).filter(Boolean).join("; ") || `Cloudflare returned HTTP ${response.status}`;
    const error = new Error(message);
    error.status = response.status;
    throw error;
  }
  return body;
}

export async function testCloudflareConnection({ domain, apiToken }) {
  const zoneName = cleanDomain(domain);
  const token = String(apiToken || "").trim();
  if (!token) throw new Error("Cloudflare API token is required.");

  // Tokens that belong to an account, not a user, can't be checked this way. Reading the zone below is what counts.
  const verification = await cf("/user/tokens/verify", token).catch(() => null);
  const zoneQuery = new URLSearchParams({ name: zoneName, status: "active", per_page: "20" });
  const zones = await cf(`/zones?${zoneQuery}`, token);
  const zone = (zones.result || []).find((item) => String(item.name || "").toLowerCase() === zoneName);
  if (!zone) throw new Error(`Cloudflare token is valid, but zone ${zoneName} was not found or is outside the token scope.`);

  const records = await cf(`/zones/${encodeURIComponent(zone.id)}/dns_records?per_page=5`, token);
  return {
    provider: "cloudflare",
    connected: true,
    tokenStatus: verification?.result?.status || "active",
    domain: zone.name,
    zoneId: zone.id,
    zoneStatus: zone.status,
    accountName: zone?.account?.name || null,
    permissions: {
      zoneRead: true,
      dnsRead: true,
      dnsWrite: "not_tested",
    },
    sampleRecordCount: Array.isArray(records.result) ? records.result.length : 0,
    note: "DNS Write is intentionally not probed because Phase 1 performs no Cloudflare writes.",
  };
}

export async function saveCloudflareIntegration({ domain, apiToken }) {
  const readiness = await testCloudflareConnection({ domain, apiToken });
  const database = db();
  const now = Math.floor(Date.now() / 1000);
  const config = JSON.stringify({ domain: readiness.domain, zoneId: readiness.zoneId, accountName: readiness.accountName });
  const secretBlob = seal(String(apiToken).trim());
  database.prepare(`
    INSERT INTO integrations(provider, display_name, config_json, secret_blob, created_at, updated_at)
    VALUES('cloudflare', 'Cloudflare', ?, ?, ?, ?)
    ON CONFLICT(provider) DO UPDATE SET
      display_name=excluded.display_name,
      config_json=excluded.config_json,
      secret_blob=excluded.secret_blob,
      updated_at=excluded.updated_at
  `).run(config, secretBlob, now, now);
  database.close();
  return readiness;
}

// The connection a person saved: on the connections page (its own encrypted file, written by another process, so it
// is read fresh each time) or through this server's API. The newest one counts.
function savedCloudflare() {
  const found = [];
  const database = db();
  const row = database.prepare("SELECT config_json, secret_blob, updated_at FROM integrations WHERE provider='cloudflare'").get();
  database.close();
  if (row) { const config = JSON.parse(row.config_json || "{}"); found.push({ config, token: () => open(row.secret_blob), updatedAt: Number(row.updated_at) || 0 }); }
  try {
    const page = loadProviderConnections().providers?.cloudflare, token = String(page?.apiToken || "").trim();
    if (token && (page.domain || page.zoneId)) found.push({ config: { domain: normalizeDnsName(page.domain) || null, zoneId: String(page.zoneId || "").trim() || null, accountName: null }, token: () => token, updatedAt: Math.floor(Date.parse(page.updatedAt || "") / 1000) || 0 });
  } catch {}
  return found.sort((one, two) => two.updatedAt - one.updatedAt)[0] || null;
}

export function getCloudflareIntegrationStatus() {
  const saved = savedCloudflare();
  if (!saved) return { provider: "cloudflare", configured: false, connected: false };
  return {
    provider: "cloudflare",
    configured: true,
    connected: null,
    domain: saved.config.domain || null,
    zoneId: saved.config.zoneId || null,
    accountName: saved.config.accountName || null,
    updatedAt: saved.updatedAt,
    credentialStored: true,
  };
}

export async function checkSavedCloudflareConnection() {
  const saved = savedCloudflare();
  if (!saved) return { provider: "cloudflare", configured: false, connected: false };
  const { config, token } = await cloudflareSavedRow();
  return { ...(await testCloudflareConnection({ domain: config.domain, apiToken: token })), configured: true, updatedAt: saved.updatedAt };
}

export async function listSavedCloudflareDnsRecords({ name = "", type = "" } = {}) {
  const { config, token } = await cloudflareSavedRow();
  const query = new URLSearchParams({ per_page: "100" });
  if (name) query.set("name", String(name).trim().toLowerCase());
  if (type) query.set("type", String(type).trim().toUpperCase());
  const result = await cf(`/zones/${encodeURIComponent(config.zoneId)}/dns_records?${query}`, token);
  return { provider: "cloudflare", domain: config.domain, records: (result.result || []).map(mapDnsRecord) };
}

// The zone ID is optional on the connections page, so it is looked up when it is missing.
async function cloudflareSavedRow() {
  const saved = savedCloudflare();
  if (!saved) throw new Error("Cloudflare is not configured.");
  const token = saved.token(), config = { ...saved.config };
  if (!config.zoneId) {
    const zones = await cf(`/zones?${new URLSearchParams({ name: config.domain, per_page: "20" })}`, token);
    config.zoneId = (zones.result || []).find((zone) => normalizeDnsName(zone.name) === config.domain)?.id;
    if (!config.zoneId) throw new Error(`The saved Cloudflare token can't see the domain ${config.domain}. It needs Zone: Read and DNS: Edit for it.`);
  }
  if (!config.domain) config.domain = normalizeDnsName((await cf(`/zones/${encodeURIComponent(config.zoneId)}`, token)).result?.name);
  return { config, token };
}

function normalizeDnsName(value) {
  return String(value || "").trim().toLowerCase().replace(/\.$/, "");
}

function isIpv4(value) {
  const parts = String(value || "").trim().split(".");
  if (parts.length !== 4) return false;
  return parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255 && String(Number(part)) === part);
}

function mapDnsRecord(record) {
  if (!record) return null;
  return {
    id: record.id,
    type: record.type,
    name: record.name,
    content: record.content,
    ttl: record.ttl,
    proxied: record.proxied ?? null,
    comment: record.comment || null,
  };
}

export async function createSavedCloudflareARecord({ name, ipv4, ttl = 1, proxied = false, comment = "" } = {}) {
  const { config, token } = await cloudflareSavedRow();
  const zoneName = normalizeDnsName(config.domain);
  const fqdn = normalizeDnsName(name);
  const address = String(ipv4 || "").trim();
  const normalizedTtl = Number(ttl || 1);

  if (!fqdn) throw new Error("DNS record name is required.");
  if (!(fqdn === zoneName || fqdn.endsWith(`.${zoneName}`))) {
    throw new Error(`DNS name '${fqdn}' is outside the configured Cloudflare zone '${zoneName}'.`);
  }
  if (!isIpv4(address)) throw new Error(`'${address}' is not a valid IPv4 address.`);
  if (!Number.isInteger(normalizedTtl) || normalizedTtl < 1 || normalizedTtl > 86400) {
    throw new Error("TTL must be 1 (Auto) or an integer from 60 through 86400 seconds.");
  }
  if (normalizedTtl !== 1 && normalizedTtl < 60) throw new Error("TTL values other than Auto must be at least 60 seconds.");

  const existingQuery = new URLSearchParams({ name: fqdn, per_page: "100" });
  const existing = await cf(`/zones/${encodeURIComponent(config.zoneId)}/dns_records?${existingQuery}`, token);
  const exactExisting = (existing.result || []).filter((record) => normalizeDnsName(record?.name) === fqdn);
  if (exactExisting.length) {
    throw new Error(`DNS name '${fqdn}' now has ${exactExisting.length} existing record(s); refusing creation.`);
  }

  let createdId = null;
  try {
    const created = await cf(`/zones/${encodeURIComponent(config.zoneId)}/dns_records`, token, {
      method: "POST",
      body: {
        type: "A",
        name: fqdn,
        content: address,
        ttl: normalizedTtl,
        proxied: Boolean(proxied),
        ...(String(comment || "").trim() ? { comment: String(comment).trim().slice(0, 500) } : {}),
      },
    });
    createdId = created?.result?.id || null;
    if (!createdId) throw new Error("Cloudflare accepted the create request but returned no DNS record ID.");

    const verifyQuery = new URLSearchParams({ type: "A", name: fqdn, per_page: "100" });
    const verify = await cf(`/zones/${encodeURIComponent(config.zoneId)}/dns_records?${verifyQuery}`, token);
    const record = (verify.result || []).find((item) => item?.id === createdId);
    if (!record) throw new Error(`Cloudflare created record ID ${createdId}, but read-back could not find it.`);
    if (normalizeDnsName(record.name) !== fqdn || String(record.content || "") !== address || record.type !== "A") {
      throw new Error("Cloudflare DNS read-back did not match the requested A record.");
    }
    if (Boolean(record.proxied) !== Boolean(proxied)) {
      throw new Error("Cloudflare DNS read-back proxy state did not match the requested value.");
    }

    return {
      provider: "cloudflare",
      domain: zoneName,
      created: true,
      verified: true,
      record: mapDnsRecord(record),
    };
  } catch (error) {
    if (createdId) {
      try {
        await cf(`/zones/${encodeURIComponent(config.zoneId)}/dns_records/${encodeURIComponent(createdId)}`, token, { method: "DELETE" });
        error.message = `${error.message} Automatic rollback deleted Cloudflare record ID ${createdId}.`;
      } catch (rollbackError) {
        error.message = `${error.message} ROLLBACK WARNING: Cloudflare record ID ${createdId} may remain: ${rollbackError.message}`;
      }
    }
    throw error;
  }
}


// The record that proves to Let's Encrypt that the name is ours. Several may exist at once, so others are left alone.
export async function createSavedCloudflareProofRecord({ name, value } = {}) {
  const { config, token } = await cloudflareSavedRow();
  const zoneName = normalizeDnsName(config.domain), fqdn = normalizeDnsName(name);
  if (!fqdn.startsWith("_acme-challenge.") || !fqdn.endsWith(`.${zoneName}`)) throw new Error(`'${fqdn}' is not a certificate check record in '${zoneName}'.`);
  if (!/^[A-Za-z0-9_-]{43}$/.test(String(value || ""))) throw new Error("That is not a certificate check value.");
  const made = await cf(`/zones/${encodeURIComponent(config.zoneId)}/dns_records`, token, { method: "POST", body: { type: "TXT", name: fqdn, content: `"${value}"`, ttl: 60, comment: "Let's Encrypt check, removed by the Vodia MCP" } });
  if (!made?.result?.id) throw new Error("Cloudflare returned no ID for the check record.");
  return made.result.id;
}

export async function deleteSavedCloudflareDnsRecordById({ recordId, expectedName = "" } = {}) {
  const { config, token } = await cloudflareSavedRow();
  const id = String(recordId || "").trim();
  const expected = normalizeDnsName(expectedName);
  if (!id) throw new Error("Cloudflare DNS record ID is required for rollback.");

  let current;
  try {
    current = await cf(`/zones/${encodeURIComponent(config.zoneId)}/dns_records/${encodeURIComponent(id)}`, token);
  } catch (error) {
    if (Number(error?.status) === 404) {
      return {
        provider: "cloudflare",
        domain: normalizeDnsName(config.domain),
        recordId: id,
        deleted: false,
        verifiedAbsent: true,
        alreadyAbsent: true,
      };
    }
    throw error;
  }

  const record = current?.result || null;
  if (!record?.id) throw new Error(`Cloudflare record ID ${id} could not be read before rollback.`);
  if (expected && normalizeDnsName(record.name) !== expected) {
    throw new Error(`Rollback safety check refused to delete record ${id}: expected '${expected}' but Cloudflare returned '${record.name || "unknown"}'.`);
  }

  await cf(`/zones/${encodeURIComponent(config.zoneId)}/dns_records/${encodeURIComponent(id)}`, token, { method: "DELETE" });

  if (expected) {
    const query = new URLSearchParams({ name: expected, per_page: "100" });
    const after = await cf(`/zones/${encodeURIComponent(config.zoneId)}/dns_records?${query}`, token);
    if ((after.result || []).some((item) => item?.id === id)) {
      throw new Error(`Cloudflare rollback delete returned success but record ID ${id} is still present.`);
    }
  } else {
    try {
      await cf(`/zones/${encodeURIComponent(config.zoneId)}/dns_records/${encodeURIComponent(id)}`, token);
      throw new Error(`Cloudflare rollback delete returned success but record ID ${id} is still readable.`);
    } catch (error) {
      if (Number(error?.status) !== 404) throw error;
    }
  }

  return {
    provider: "cloudflare",
    domain: normalizeDnsName(config.domain),
    recordId: id,
    deleted: true,
    verifiedAbsent: true,
    alreadyAbsent: false,
    record: mapDnsRecord(record),
  };
}

export function disconnectCloudflareIntegration() {
  const database = db();
  const result = database.prepare("DELETE FROM integrations WHERE provider='cloudflare'").run();
  database.close();
  let page = false; try { page = Boolean(loadProviderConnections().providers?.cloudflare); if (page) deleteProviderConnection("cloudflare"); } catch {}
  return { provider: "cloudflare", configured: false, disconnected: page || Number(result.changes || 0) > 0 };
}
