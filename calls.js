// The PBX finds one call by its record number (the "id" in the call list), not by its SIP Call-ID.
// People and AI apps usually have the Call-ID, so look the number up in the same tenant first.
const PAGE_SIZE = 500;
const MAX_PAGES = 10;

export async function resolveCallRecordId({ domain, callId, fetchPage }) {
  const wanted = String(callId ?? "").trim();
  if (!wanted) throw new Error("A call ID is required.");
  if (/^\d{1,10}$/.test(wanted)) return wanted;
  for (let page = 1; page <= MAX_PAGES; page += 1) {
    const rows = await fetchPage({ domain, page, size: PAGE_SIZE });
    if (!Array.isArray(rows)) break;
    const match = rows.find((row) => row?.call_id === wanted);
    if (match) return String(match.id);
    if (rows.length < PAGE_SIZE) break;
  }
  throw new Error("No call with this Call-ID was found in this tenant. Use get_tenant_cdrs to list its calls.");
}
