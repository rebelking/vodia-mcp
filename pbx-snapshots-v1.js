// The PBX's own system snapshots: a copy of its whole folder, kept on the PBX's disk.
//
// All on one address (seen in the admin page, PBX 70.10): GET /rest/system/snapshot lists them, ?name=NEW makes one
// and ?id=NAME restores one. Making one answers with the script's progress as text, over 1 MB for a small PBX, and
// may only answer when it is done. So the answer is read as it comes, only its end is kept, and the list decides
// whether it worked. The name is handed to a script on the PBX, so only plain characters are allowed in it.
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const ADDRESS = "/rest/system/snapshot";

export const validSnapshotName = (name) => /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(String(name)) && !String(name).includes("..");
export const newSnapshotName = (now = new Date()) => `MCP-snapshot-${now.toISOString().slice(0, 19).replace(/[-:]/g, "").replace("T", "-")}`;

export async function pbxSnapshots(callOperation) {
  const data = (await callOperation("get_rest_system_snapshot_2", {})).data;
  return (Array.isArray(data) ? data : Object.values(data || {})).filter((row) => row && typeof row === "object" && row.name);
}

// The words that matter in the script's output, without colors and progress lines.
export function readProgress(text) {
  const lines = String(text || "").replace(/\x1b\[[0-9;]*m/g, "").split(/[\r\n]+/).map((l) => l.trim());
  const said = (tag) => lines.filter((l) => l.startsWith(`[${tag}]`)).map((l) => l.slice(tag.length + 2).trim());
  const all = lines.join("\n");
  return { success: said("SUCCESS").length > 0, error: said("ERROR").join(" ").slice(0, 300) || null, size: /\bSize:\s*([\d.]+\s*[KMGT]?B?)/i.exec(all)?.[1] || null, diskSpace: /Available:\s*([\d.]+\s*%)/i.exec(all)?.[1] || null };
}

async function headAndTail(response, keep = 8192) {
  let head = "", tail = ""; const decode = new TextDecoder();
  for await (const part of response.body || []) {
    const text = decode.decode(part, { stream: true });
    if (head.length < keep) head += text.slice(0, keep - head.length);
    tail = (tail + text).slice(-keep);
  }
  return `${head}\n${tail}`;
}

export async function createPbxSnapshot({ base, headers, name, callOperation, maxMs = 10 * 60_000, everyMs = 4000 }) {
  if (!validSnapshotName(name)) throw new Error("That snapshot name is not allowed.");
  const url = new URL(`${base}${ADDRESS}`); url.searchParams.set("name", name);
  const end = Date.now() + maxMs;
  let said = {}, lost = null;
  try {
    const response = await fetch(url, { headers, signal: AbortSignal.timeout(maxMs) });
    if (!response.ok) { await response.body?.cancel(); throw Object.assign(new Error(`The PBX answered HTTP ${response.status}. No snapshot was made.`), { refused: true }); }
    said = readProgress(await headAndTail(response));
  } catch (error) {
    if (error.refused) throw error;
    lost = error; // the connection went, but the PBX may still be working on it
  }
  if (said.error && !said.success) throw new Error(`The PBX could not make the snapshot: ${said.error}`);
  // Never asked for a second time: only the list is read until it is there.
  let row = null;
  do {
    try { row = (await pbxSnapshots(callOperation)).find((r) => r.name === name) || null; } catch {}
    if (row?.state === "completed") return { name, ...said };
    if (row && /fail|error/i.test(String(row.state))) break;
    if (!row && !lost && !said.success) break;
    await sleep(everyMs);
  } while (Date.now() < end);
  throw new Error(row ? `The PBX lists snapshot ${name} as "${row.state}", not completed. Check it with list_snapshots before relying on it.`
    : `Snapshot ${name} is not in the PBX's list${lost ? ` and the connection was lost (${lost.message})` : ""}. Do not count on it; look at list_snapshots before trying again.`);
}

export async function restorePbxSnapshot({ base, headers, name }) {
  const url = new URL(`${base}${ADDRESS}`); url.searchParams.set("id", name);
  const response = await fetch(url, { headers, signal: AbortSignal.timeout(60_000) });
  if (!response.ok) throw new Error(`The PBX answered HTTP ${response.status} to the snapshot restore.`);
}
