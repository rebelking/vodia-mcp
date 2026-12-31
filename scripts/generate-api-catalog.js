#!/usr/bin/env node

import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import YAML from "yaml";

const OFFICIAL_SPEC_URL = "https://doc.vodia.com/openapi/vodia-rest-api.yaml";
const projectRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const outputPath = resolve(projectRoot, "generated/api-catalog.json");
const METHODS = new Set(["get", "post", "put", "patch", "delete"]);

const NEVER_CALL = [
  /^\/rest\/system\/syncrpc$/,
  /^\/rest\/domain\/\{domain\}\/syncrpc$/,
  /^\/rest\/system\/http(?:\/|$)/,
  /^\/rest\/system\/textedit$/,
  /^\/rest\/system\/pagedefault\/\{filename\}$/,
];

const BINARY_READS = [
  /\/wave\//,
  /^\/rest\/system\/pcap$/,
  /^\/rest\/user\/\{account\}\/message\/\{message_id\}$/,
  /^\/rest\/account\/\{account\}\/alias\/\{id\}$/,
  /^\/rest\/domain\/\{domain\}\/account\/\{ext\}\/image$/,
];

const EXTERNAL_ACTION_GETS = [
  /^\/rest\/acd\/\{account\}\/email\//,
  /^\/rest\/hunt\/\{account\}\/email\//,
  /^\/rest\/system\/testemail$/,
  /^\/rest\/user\/\{account\}\/check-sync$/,
];

// These operations can change authentication, connector reachability, PBX
// software, licensing, system-wide executable content, or entire tenants.
// They remain catalogued, but require the separate break-glass policy switch.
const CRITICAL_WRITES = [
  /^\/rest\/system\/2nd$/,
  /^\/rest\/system\/access$/,
  /^\/rest\/system\/administrators$/,
  /^\/rest\/system\/billing$/,
  /^\/rest\/system\/certs$/,
  /^\/rest\/system\/config$/,
  /^\/rest\/system\/license$/,
  /^\/rest\/system\/login$/,
  /^\/rest\/system\/script$/,
  /^\/rest\/system\/session$/,
  /^\/rest\/system\/swupdate$/,
  /^\/rest\/system\/wave\/audio\//,
  /^\/rest\/system\/domains\/\{domain_primary_dns\}$/,
];

function resolveRef(document, value) {
  if (!value?.$ref?.startsWith("#/")) return value;
  return value.$ref
    .slice(2)
    .split("/")
    .map((part) => part.replace(/~1/g, "/").replace(/~0/g, "~"))
    .reduce((current, key) => current?.[key], document);
}

function requestBodyMetadata(document, requestBody) {
  const resolved = resolveRef(document, requestBody);
  if (!resolved) return null;
  const content = resolved.content || {};
  const contentTypes = Object.keys(content);
  const preferredType = contentTypes.find((type) => type === "application/json")
    || contentTypes.find((type) => type.includes("json"))
    || contentTypes[0];
  const media = preferredType ? content[preferredType] : null;
  const schema = resolveRef(document, media?.schema) || media?.schema || null;
  return {
    required: Boolean(resolved.required),
    contentTypes,
    schema,
    example: media?.example ?? schema?.example ?? null,
  };
}

function responseMetadata(document, responses = {}) {
  return Object.fromEntries(Object.entries(responses).map(([status, response]) => {
    const resolved = resolveRef(document, response) || response;
    return [status, {
      description: resolved?.description || null,
      contentTypes: Object.keys(resolved?.content || {}),
    }];
  }));
}

function classify(path, method, operation) {
  if (NEVER_CALL.some((rule) => rule.test(path))) {
    return { callable: false, risk: "blocked", reason: "Arbitrary, synchronization, or private server operation." };
  }
  if (method === "get" && BINARY_READS.some((rule) => rule.test(path))) {
    return { callable: false, risk: "specialized", reason: "Binary content requires a dedicated size-limited tool." };
  }
  if (method === "get" && EXTERNAL_ACTION_GETS.some((rule) => rule.test(path))) {
    return { callable: true, risk: "elevated", adminTier: "elevated", reason: "GET operation performs an external action and must use plan/apply." };
  }
  if (method === "get") return { callable: true, risk: "read", adminTier: "read", reason: null };

  const critical = CRITICAL_WRITES.some((rule) => rule.test(path));
  if (method === "delete") {
    return { callable: true, risk: "destructive", adminTier: critical ? "critical" : "destructive", reason: null };
  }

  const text = `${operation.summary || ""} ${operation.description || ""}`.toLowerCase();
  const elevated = /send|call control|upload|software|restart|reboot|token|password|certificate|fax|sms|email/.test(text);
  return {
    callable: true,
    risk: critical ? "elevated" : elevated ? "elevated" : "write",
    adminTier: critical ? "critical" : elevated ? "elevated" : "standard",
    reason: null,
  };
}

async function loadSpec() {
  const fileFlagIndex = process.argv.indexOf("--spec-file");
  if (fileFlagIndex !== -1) {
    const requestedPath = process.argv[fileFlagIndex + 1];
    if (!requestedPath) throw new Error("--spec-file requires a path");
    return readFile(resolve(requestedPath), "utf8");
  }
  const response = await fetch(OFFICIAL_SPEC_URL, {
    headers: { Accept: "application/yaml, text/yaml, text/plain" },
    signal: AbortSignal.timeout(30_000),
  });
  if (!response.ok) throw new Error(`Unable to fetch Vodia OpenAPI specification: HTTP ${response.status}`);
  return response.text();
}

const document = YAML.parse(await loadSpec());
// With a parameter this address makes or restores a snapshot, so the catalog only knows it as a plain list.
{
  const list = document.paths?.["/rest/system/snapshot"]?.get;
  if (list) { list.parameters = []; list.description = "Returns available system snapshots (backups) with their name, creation timestamp, and state. Only the list is a read: creating, restoring and deleting go through plan_snapshot_action."; }
}
// The PBX's own Buttons page reads one device's keys with ?mac= or ?ipei=. The specification leaves that out.
const PORTAL_PARAMETERS = { get_rest_system_access: [
  // Not in the specification, but on doc.vodia.com under Vodia Monitor, Blocked IPs.
  { name: "type", in: "query", required: false, description: "blocklist for the PBX's record of blocked addresses, connections for the connection counts. Leave out for the access list as it is now.", type: "string", enum: ["blocklist", "connections"], example: "blocklist" },
  { name: "page", in: "query", required: false, description: "Page number, from 1. Only with type.", type: "string", enum: null, example: "1" },
  { name: "size", in: "query", required: false, description: "Rows per page. Only with type; the PBX gives 1 without it.", type: "string", enum: null, example: "100" },
], get_rest_domain_domain_generated: [
  { name: "id", in: "query", required: false, description: "Number of one file in the history. Gives the text of that file as it was sent to the phone, with passwords hidden.", type: "string", enum: null, example: null },
], get_rest_user_account_buttons: [
  { name: "mac", in: "query", required: false, description: "Twelve-character phone MAC address. Give one to read that device's keys (Buttons page of the PBX, 70.10). Without it the answer is only the list of devices.", type: "string", enum: null, example: null },
  { name: "ipei", in: "query", required: false, description: "Ten-character IPEI of a DECT handset. Give one to read that device's keys (Buttons page of the PBX, 70.10). Without it the answer is only the list of devices.", type: "string", enum: null, example: null },
] };
const operations = [];
for (const [path, pathItem] of Object.entries(document.paths || {})) {
  for (const [method, operation] of Object.entries(pathItem || {})) {
    if (!METHODS.has(method) || !operation) continue;
    const parameters = [...(pathItem.parameters || []), ...(operation.parameters || [])]
      .map((parameter) => resolveRef(document, parameter))
      .filter(Boolean)
      .map((parameter) => ({
        name: parameter.name,
        in: parameter.in,
        required: Boolean(parameter.required),
        description: parameter.description || null,
        type: parameter.schema?.type || "string",
        enum: parameter.schema?.enum || null,
        example: parameter.example ?? null,
      }));
    const classification = classify(path, method, operation);
    operations.push({
      operationId: operation.operationId || `${method}_${path.replace(/[^a-z0-9]+/gi, "_")}`,
      method: method.toUpperCase(),
      path,
      summary: operation.summary || `${method.toUpperCase()} ${path}`,
      description: operation.description || null,
      tags: operation.tags || [],
      parameters,
      requestBody: requestBodyMetadata(document, operation.requestBody),
      responses: responseMetadata(document, operation.responses),
      callable: classification.callable,
      risk: classification.risk,
      adminTier: classification.adminTier || (classification.risk === "blocked" ? "blocked" : "specialized"),
      blockedReason: classification.reason,
    });
  }
}
for (const operation of operations) operation.parameters.push(...(PORTAL_PARAMETERS[operation.operationId] || []).filter((extra) => !operation.parameters.some((known) => known.name === extra.name)));
operations.sort((a, b) => a.operationId.localeCompare(b.operationId));
const counts = Object.fromEntries([...METHODS].map((method) => [method.toUpperCase(), operations.filter((o) => o.method === method.toUpperCase()).length]));
const result = {
  generatedAt: new Date().toISOString(),
  source: OFFICIAL_SPEC_URL,
  openapiVersion: document.openapi || null,
  vodiaApiVersion: document.info?.version || null,
  totalOperations: operations.length,
  counts,
  operations,
};
await mkdir(dirname(outputPath), { recursive: true });
await writeFile(outputPath, `${JSON.stringify(result, null, 2)}\n`, "utf8");
console.log(`Generated ${result.totalOperations} operations for Vodia API ${result.vodiaApiVersion}: ${JSON.stringify(counts)}`);
