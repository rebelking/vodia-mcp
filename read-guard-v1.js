// Some addresses on the PBX look like reads (GET) but do something. The worst one: GET /rest/system/snapshot
// lists the snapshots, but with ?id= it restores the WHOLE PBX and with ?name= it makes a new snapshot.
// Every read goes through here with the address that will really be called, so it does not matter which tool,
// catalog entry or taught operation it came from. Making, restoring and deleting snapshots has its own plan
// (plan_snapshot_action), which a person approves.
const cleanPath = (path) => { let p = String(path); try { p = decodeURIComponent(p); } catch {} return p.replace(/\/{2,}/g, "/").replace(/\/+$/, "").toLowerCase(); };

export function assertPlainRead(url) {
  const at = url instanceof URL ? url : new URL(url);
  if (cleanPath(at.pathname) === "/rest/system/snapshot" && [...at.searchParams.keys()].length) {
    throw new Error("Blocked: on this address a parameter makes or restores a snapshot of the whole PBX, so it is not a read. Use list_snapshots to see them and plan_snapshot_action to create, restore or delete one.");
  }
}

// For operations taught by an AI app: a GET the catalog knows as an action (reboot a phone, send an email,
// run a command) or keeps blocked stays off limits, whatever it was called when it was taught.
export function assertNotAction(url, operations) {
  assertPlainRead(url);
  const path = cleanPath((url instanceof URL ? url : new URL(url)).pathname);
  const hit = operations.find((op) => op.method === "GET" && (op.risk !== "read" || !op.callable) &&
    new RegExp(`^${cleanPath(op.path).split(/\{[^}]+\}/).map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("[^/]+")}$`).test(path));
  if (hit) throw new Error(`Blocked: this address is listed as '${hit.operationId}', which is not a plain read${hit.blockedReason ? ` (${hit.blockedReason})` : ""}.`);
}
