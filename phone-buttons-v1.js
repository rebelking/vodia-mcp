// Phone buttons (line keys, BLF, speed dials). The PBX answers /rest/user/{account}/buttons with only the list of
// devices. The keys of one device come from the same address with ?mac= (or ?ipei= for a DECT handset), as the
// PBX's own Buttons page does. Saving replaces every key of that one device, so a change is always built on what
// was just read, and is only ever for one named device.
//
// One device as read: { address, name, vendor, model, template, buttons: { buttons: [set keys] },
//                       device: { buttons: [every key the model has], modes: { mode: [types it allows] } } }

const clean = (value) => String(value ?? "").trim();
export const deviceId = (value) => { const id = clean(value).replace(/[^0-9a-f]/gi, "").toUpperCase(); return id.length === 12 || id.length === 10 ? id : ""; };
// The names the PBX page shows for the key types.
export const TYPE_NAMES = {
  none: "Not assigned", local: "Configure on phone", private: "Private line", attendant: "Auto Attendant", hunt: "Ring Group", queue: "Call Queue", extension: "Extension BLF",
  conference: "Conference", flag: "Service Flag", park: "Park Orbit", ivrnode: "Voice Agent", coline: "CO-Line", page: "Paging", speed: "Speed dial", external: "External Account",
  intercom: "Intercom", vm: "Voicemail", ldap: "LDAP", dnd: "Do not disturb (DND)", login: "Agent login/logout", redirect: "Redirect", group: "Pickup group", cell: "Cell Phone", url: "URL",
  transfer: "Transfer", hold: "Hold", mute: "Mute", redial: "Redial", record: "Record", prefix: "Prefix", dtmf: "DTMF", minibrowser: "PBX Menu", grandstream: "Grandstream",
};
// What people call them.
const ALIASES = { line: "private", "line key": "private", "private line": "private", blf: "extension", "busy lamp": "extension", "speed dial": "speed", "ring group": "hunt", "voice agent": "ivrnode", voicemail: "vm", "park orbit": "park", "do not disturb": "dnd", "auto attendant": "attendant", "call queue": "queue", "service flag": "flag", empty: "none", template: "default", "use template": "default" };
export function typeFor(value) {
  const text = clean(value).toLowerCase();
  return ALIASES[text] || Object.keys(TYPE_NAMES).find((key) => TYPE_NAMES[key].toLowerCase() === text) || text;
}
const NO_VALUE = new Set(["none", "local", "private", "default", "dnd", "hold", "mute", "redial", "record"]);
const keysOf = (value) => { let data = value; if (typeof data === "string") { try { data = JSON.parse(data); } catch { data = null; } } return Array.isArray(data) ? data : Array.isArray(data?.buttons) ? data.buttons : []; };
// One key the way the PBX page sends it: empty parts are left out.
export function pageKey(key) {
  const out = { type: clean(key.type), number: clean(key.number), name: clean(key.name), sort: Number(key.sort) || 1, group: Number(key.group) || 1 };
  const mode = clean(key.mode); if (mode && mode !== "1") out.mode = mode;
  for (const part of ["identity", "parameter", "pickup", "label"]) if (clean(key[part])) out[part] = clean(key[part]);
  if (key.fixed === true || key.fixed === "true") out.fixed = true;
  return out;
}
const inOrder = (keys) => [...keys].sort((a, b) => a.group - b.group || a.sort - b.sort || a.number.localeCompare(b.number));

// Reads every device of an account, with its keys. registered: the device ids that are registered now.
export async function readDevices(callOperation, account, registered = new Set()) {
  const list = (await callOperation("get_rest_user_account_buttons", { pathParams: { account } })).data;
  const devices = [];
  for (const row of Array.isArray(list) ? list : []) {
    const address = deviceId(row?.address ?? row?.mac);
    if (!address) continue;
    let detail = null, error = "";
    try { detail = (await callOperation("get_rest_user_account_buttons", { pathParams: { account }, queryParams: { [address.length === 10 ? "ipei" : "mac"]: address } })).data; } catch (cause) { error = clean(cause?.message || cause).slice(0, 200); }
    if (Array.isArray(detail)) detail = detail.find((item) => deviceId(item?.address) === address) || null;
    const all = keysOf(detail?.device).map(pageKey), readable = Boolean(detail && (detail.buttons !== undefined || detail.device));
    devices.push({
      address, name: clean(row.name ?? detail?.name), vendor: clean(detail?.vendor), model: clean(detail?.model), registered: registered.has(address), template: clean(detail?.template) || "0",
      readable, ...(readable ? {} : { error: error || "The PBX gave no key details for this device." }),
      keys: inOrder(keysOf(detail?.buttons).map(pageKey)), all, modes: detail?.device?.modes && typeof detail.device.modes === "object" ? detail.device.modes : {},
    });
  }
  return devices;
}
export const deviceLabel = (d) => `${[d.vendor, d.model].filter(Boolean).join(" ") || "Phone"}${d.name ? ` "${d.name}"` : ""} (${d.address}, ${d.registered ? "registered now" : "not registered"})`;
export const keyText = (key) => !key ? "Use template" : `${TYPE_NAMES[key.type] || key.type}${key.parameter ? ` ${key.parameter}` : ""}${key.label ? ` "${key.label}"` : ""}`;

// The device a change is for. With more than one, the person has to pick: never guessed, not even from which is registered.
export function pickDevice(devices, wanted) {
  if (!devices.length) throw new Error("No phone is set up for this extension, so it has no buttons to change.");
  if (clean(wanted)) {
    const id = deviceId(wanted), hit = devices.find((d) => d.address === id);
    if (!hit) throw new Error(`${clean(wanted)} is not a device of this extension. It has: ${devices.map(deviceLabel).join("; ")}.`);
    return hit;
  }
  if (devices.length > 1) throw new Error(`This extension has ${devices.length} devices. Ask the person which one to change, then pass it as device: ${devices.map(deviceLabel).join("; ")}.`);
  return devices[0];
}

// Applies single-key changes to what the device has now. Returns the full list to save and what changed.
// lineLabel: what a line key says when no label is given, "2039: Sofia Webb" as the PBX page suggests. Without a
// label some phones (Grandstream) show nothing under the key.
export function changeKeys(device, changes, { lineLabel = "" } = {}) {
  if (!device.readable) throw new Error(`The keys of ${deviceLabel(device)} could not be read, so nothing is changed: saving would erase the ones that are there. ${device.error || ""}`.trim());
  const groups = [...new Map(device.all.map((key) => [key.group, key.name])).entries()].sort((a, b) => a[0] - b[0]);
  const next = new Map(device.keys.map((key) => [key.number, key])), rows = [], seen = new Set();
  for (const change of changes) {
    const wanted = clean(change.section).toLowerCase();
    const group = wanted ? groups.find(([id, name]) => name.toLowerCase() === wanted || String(id) === wanted) : groups[0];
    if (!group) throw new Error(`This phone has no "${change.section}" section. It has: ${groups.map(([, name]) => name).join(", ") || "none"}.`);
    const slot = device.all.find((key) => key.group === group[0] && key.sort === Number(change.button));
    if (!slot) throw new Error(`This phone has no button ${change.button} in ${group[1]}. It has ${device.all.filter((key) => key.group === group[0]).length}.`);
    const where = `${slot.name} ${slot.sort}`.trim();
    if (seen.has(slot.number)) throw new Error(`Button ${where} is given twice.`);
    seen.add(slot.number);
    if (slot.fixed) throw new Error(`Button ${where} is fixed on this phone and can't be changed.`);
    const before = next.get(slot.number) || null, type = typeFor(change.type);
    if (type === "default") { next.delete(slot.number); rows.push({ button: where, before: keyText(before), after: keyText(null) }); continue; }
    const allowed = device.modes[slot.mode || "1"];
    if (Array.isArray(allowed) ? !allowed.includes(type) : !TYPE_NAMES[type]) throw new Error(`Button ${where} can't be "${change.type}" on this phone. It can be: ${(allowed || Object.keys(TYPE_NAMES)).map((item) => TYPE_NAMES[item] || item).join(", ")}.`);
    const value = clean(change.value);
    if (!value && ["extension", "speed", "park", "hunt", "queue", "attendant", "ivrnode", "conference", "flag"].includes(type)) throw new Error(`Button ${where} as ${TYPE_NAMES[type]} needs a value: the number it is for.`);
    if (value && NO_VALUE.has(type)) throw new Error(`Button ${where} as ${TYPE_NAMES[type] || type} takes no value.`);
    const key = pageKey({ ...slot, identity: change.identity, parameter: value, label: clean(change.label) || (type === "private" ? lineLabel : ""), pickup: "", fixed: false, type });
    next.set(slot.number, key);
    rows.push({ button: where, before: keyText(before), after: keyText(key) });
  }
  return { keys: inOrder([...next.values()]), rows };
}
export const saveBody = (device, keys, template) => ({ mac: device.address, template: clean(template) || device.template, buttons: { buttons: inOrder(keys.map(pageKey)) } });
