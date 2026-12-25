// "Find a problem": one check for the setup page and for the AI app's diagnosis card, so both say the same.
// checkPhone looks at one phone, checkTenant at every phone of a tenant that made calls lately.
import { readRegistrations, readRegistrationHistory, readCall, readCapture, diagnose, droppedTogether } from "./diagnose-v1.js";
import { readSound, compareSound, soundOfTenant, customerNote } from "./sound-v1.js";

const LISTING = "get_rest_domain_domain_cdrs_1", RECORD = "get_rest_domain_domain_cdr";
const firstOf = (data) => (Array.isArray(data) ? data[0] : data) || {};

// read(operationId, { pathParams, queryParams }) returns the PBX's answer. readPcap(callId) returns the capture's bytes.
export async function checkPhone({ domain, extension, symptom = "other", callId, calls: howMany = 10, read, readPcap }) {
  const ext = String(extension).trim(), account = `${ext}@${domain}`, sources = {}, missing = {};
  const ask = async (name, operationId, args) => { try { const data = await read(operationId, args); sources[name] = true; return data; } catch (error) { missing[name] = String(error?.message || error).slice(0, 200); return null; } };
  const [regRows, histRows, list] = await Promise.all([
    ask("registrations", "get_rest_domain_domain_registrations", { pathParams: { domain } }),
    ask("registrationHistory", "get_rest_user_account_reghist", { pathParams: { account } }),
    ask("callRecords", LISTING, { pathParams: { domain }, queryParams: { page: 1, size: 200 } }),
  ]);
  const all = (Array.isArray(list) ? list : []).filter((row) => row && row.id !== undefined), isWanted = (row) => String(row.id) === String(callId) || row.call_id === callId;
  let rows = all.filter((row) => (row.extensions || []).map(String).includes(ext));
  if (callId) rows = [...rows.filter(isWanted), ...rows.filter((row) => !isWanted(row))];
  rows = rows.slice(0, howMany);
  const calls = [], known = new Map();
  for (const row of rows) { try { const record = firstOf(await read(RECORD, { pathParams: { domain }, queryParams: { id: row.id } })); known.set(String(row.id), record); calls.push(readCall({ ...record, pcap: row.pcap, id: row.id })); } catch {} }
  let capture = [], capturedCall = null;
  const withPcap = rows.find((row) => row.pcap && (!callId || isWanted(row)));
  if (withPcap && readPcap) { try { capture = readCapture(await readPcap(String(withPcap.id))); capturedCall = withPcap.id; sources.capture = true; } catch (error) { missing.capture = String(error?.message || error).slice(0, 200); } }
  const registrations = readRegistrations(regRows, ext), history = Array.isArray(histRows) ? readRegistrationHistory(histRows) : null;
  // Drops at the same time every night: is it the PBX's own nightly reboot, and did other phones drop too?
  let rebootPhones = null, tz = "", others = null;
  if (history?.nightly) {
    const settings = firstOf(await ask("tenantSettings", "get_rest_domain_domain_settings", { pathParams: { domain } }));
    if (settings.reboot_phones !== undefined) rebootPhones = String(settings.reboot_phones).toLowerCase() === "true";
    tz = String(settings.tz || "");
    const moments = history.nightly.drops.map((d) => d.at).slice(-3);
    const peers = [...new Set((Array.isArray(regRows) ? regRows : []).filter((row) => row?.user && row.contact && !row.event && String(row.user) !== ext).map((row) => String(row.user)))].slice(0, 8);
    const seen = await Promise.all(peers.map(async (peer) => {
      try { const drops = await read("get_rest_user_account_reghist", { pathParams: { account: `${peer}@${domain}` } }); return Array.isArray(drops) && drops.length ? droppedTogether(moments, readRegistrationHistory(drops).drops) >= Math.min(2, moments.length) : null; } catch { return null; }
    }));
    const answers = seen.filter((value) => value !== null);
    others = { checked: answers.length, together: answers.filter(Boolean).length };
  }
  // Compared with the other phones. A phone that only loses its registration has no sound to compare.
  let sound = null;
  if (symptom !== "registration_drops" && all.length) {
    try { sound = compareSound({ legs: (await readSound({ domain, phone: ext, read, rows: all, registrations: regRows || [], known })).legs, phone: ext }); sources.comparison = true; }
    catch (error) { missing.comparison = String(error?.message || error).slice(0, 200); }
  }
  const result = diagnose({ symptom, extension: ext, registrations, history, calls, capture, rebootPhones, tz, others, sound });
  return { domain, ...result, registrations,
    history: history ? { ...history, drops: history.drops.slice(-10), nightly: history.nightly ? { ...history.nightly, drops: history.nightly.drops.length, rebootPhones, otherPhones: others } : null } : null,
    calls: calls.map(({ id, at, talked, answered, legs, pcap }) => ({ id, at, talked, answered, pcap, legs })), sound,
    // The customer's text is about sound, so it is only given when the sound decided the answer.
    customerNote: sound && result.verdict === sound.where ? customerNote({ domain, result: sound }) : "", capturedCall, sources: Object.keys(sources), unavailable: missing };
}

export async function checkTenant({ domain, read }) {
  const registrations = await read("get_rest_domain_domain_registrations", { pathParams: { domain } }).catch(() => []);
  const { legs, read: count, failed } = await readSound({ domain, read, registrations, more: 60 });
  return { domain, ...soundOfTenant(legs), read: count, failed };
}
